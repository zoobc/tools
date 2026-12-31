// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
// Load the bundle the way a page would (a plain script defining a global) and run the vectors it
// can run without a node: keys, addresses, messages, every transaction type, node keys, sealing; then its client
// against a stand-in node on this machine. node js/test.cjs
const fs = require("node:fs"), path = require("node:path"), assert = require("node:assert/strict");
const ZBC = require(path.join(__dirname, "zbc.js"));
const V = path.join(__dirname, "..", "spec", "vectors");
const load = (f) => ZBC.parseJson(fs.readFileSync(path.join(V, f), "utf8"));
let n = 0;
for (const s of load("keys.json").seeds) { const kp = ZBC.keyPairFromSeed(s.seed); assert.equal(kp.address, s.address); assert.equal(kp.nodeAddress, s.node_address); n++; }
for (const w of load("keys.json").wallets) for (const a of w.accounts) { assert.equal(ZBC.walletAccount(w.mnemonic, a.index, w.passphrase).address, a.address); n++; }
for (const v of load("addresses.json").vectors) {
  if (v.valid) { const p = ZBC.parseAddress(v.input, v.chain ?? ""); assert.equal(p.type, v.account_type, v.input); assert.equal(ZBC.bytesToHex(p.bytes), v.address_bytes, v.input); assert.equal(p.typeName, v.type_label, v.input); }
  else assert.throws(() => ZBC.parseAddress(v.input, v.chain ?? ""), Error, v.input);
  n++;
}
{
  const m = load("messages.json");
  for (const v of m.vectors) { const s = ZBC.signMessage(v.seed, ZBC.hexToBytes(v.message_hex), v.genesis_hash); assert.equal(s.signature, v.signature); assert.equal(s.scheme, "ZBC-MSG-v2"); assert.equal(s.genesis_hash, v.genesis_hash); assert.ok(ZBC.verifyMessage(v.address, ZBC.hexToBytes(v.message_hex), v.signature, v.genesis_hash)); n++; }
  for (const v of m.legacy_v1) {   // ZBC-MSG-v1 verifies until the sunset (2026-12-01T00:00:00Z), never after
    const r = ZBC.verifyMessageDetailed(v.address, ZBC.hexToBytes(v.message_hex), v.signature, m.vectors[0].genesis_hash, ZBC.MESSAGE_SIGNING_V1_SUNSET - 1);
    assert.ok(r.valid, v.message); assert.equal(r.scheme, "ZBC-MSG-v1 (accepted until 2026-12-01)");
    assert.equal(ZBC.verifyMessage(v.address, ZBC.hexToBytes(v.message_hex), v.signature, m.vectors[0].genesis_hash, ZBC.MESSAGE_SIGNING_V1_SUNSET), false, v.message); n++;
  }
  for (const i of m.invalid) { assert.equal(ZBC.verifyMessage(i.address, ZBC.utf8(i.message), i.signature, i.genesis_hash), false, i.case); n++; }
}
const senderOf = (v) => (ZBC.isNodeKeyText(v.key) ? ZBC.nodeKeyPair(v.key) : ZBC.keyPairFromSeed(v.key));
const defOf = (command) => { const d = ZBC.COMMAND_BY_NAME.get(command); if (!d) throw new Error("no description of the command " + command); return d; };
const paramsOf = (v) => { const p = { ...v.params }; for (const [k, x] of Object.entries(v.options ?? {})) p["--" + k] = x === true ? "" : String(x); return p; };
function envelope(v, body, recipient = new Uint8Array()) {
  const d = defOf(v.command), sender = senderOf(v);
  if (d.recipient === "required") recipient = ZBC.parseAccount(v.params.recipient, v.chain ?? "").bytes;
  else if (d.recipient.startsWith("from:")) recipient = ZBC.parseAccount(v.params[d.recipient.slice(5)]).bytes;
  else assert.equal(d.recipient, "none", v.name);
  let message = v.message ?? "";
  if (v.node_registry !== undefined && v.node_registry !== null) {   // claim-node: the registered owner, and the notice when the signer is someone else
    const node = ZBC.typedNodeLayout(v.command, v.params) ? ZBC.nodeArg(v.params.node_privkey).hash : ZBC.keyPairFromSeed(v.params.node_privkey).publicKey;
    ({ recipient, message } = ZBC.claimNotice(v.node_registry, node, sender.accountBytes));
  }
  const escrow = v.escrow ? { approver: v.escrow.approver, commission: BigInt(v.escrow.commission ?? 0), timeout: BigInt(v.escrow.timeout ?? 0), instruction: v.escrow.instruction ?? "" } : null;
  return ZBC.signTransaction({ type: v.type, timestamp: BigInt(v.timestamp), sender: sender.accountBytes, recipient, fee: BigInt(v.fee), body, escrow, message: ZBC.utf8(message) }, sender, ZBC.signingContext(v.genesis));
}
function checkSigned(v, tx) {
  assert.equal(ZBC.bytesToHex(tx.bytes), v.expected.transaction_bytes, v.name);
  assert.equal(ZBC.bytesToHex(tx.digest), v.expected.digest, v.name);
  assert.equal(ZBC.bytesToHex(tx.hash), v.expected.transaction_hash, v.name);
}
for (const v of load("transactions.json").vectors) {
  assert.ok(v.command === "send-zbc" || v.command === "approve-escrow", v.name);
  const body = v.command === "send-zbc" ? ZBC.sendZbcBody(BigInt(v.params.amount)) : ZBC.approvalEscrowBody(Number(v.params.approval), ZBC.hexToBytes(v.params.transaction_hash));
  assert.equal(ZBC.bytesToHex(body), v.expected.body, v.name);
  checkSigned(v, envelope(v, body)); n++;
}
async function everyType() {   // every vector of every type, as the suite of ../ts runs them
  for (const v of [...load("transactions-all.json").vectors, ...load("node-keys.json").transactions]) {
    const d = defOf(v.command), sender = senderOf(v), ctx = ZBC.signingContext(v.genesis);
    let body, recipient = new Uint8Array();
    if (d.custom !== null && ZBC.CUSTOM.includes(d.custom)) {
      const built = await ZBC.build(d, paramsOf(v), sender, ctx, { chain: v.chain ?? "", messageBytes: ZBC.utf8(v.message ?? "").length });
      assert.equal(built.type, v.type, v.name);
      body = built.body; recipient = built.recipient;
    } else if (d.custom === "multisig" || d.custom === "settle") {
      body = ZBC.customBody({ def: d, params: paramsOf(v), sender, ctx, timestamp: BigInt(v.timestamp) }).body;
    } else {
      const referenceBlock = v.reference_block ? { hash: ZBC.hexToBytes(v.reference_block.block_hash), height: Number(v.reference_block.height) } : undefined;
      const bc = { sender, files: Object.fromEntries(Object.entries(v.files ?? {}).map(([k, h]) => [k, ZBC.hexToBytes(h)])), computed: {} };
      ZBC.computeFields({ def: d, params: paramsOf(v), sender, ctx, timestamp: BigInt(v.timestamp), referenceBlock }, bc);
      body = ZBC.buildBody(d, v.params, bc);
    }
    assert.equal(ZBC.bytesToHex(body), v.expected.body, v.name); n++;
    if (v.name === "claim-node/other-claimer") continue;   // kept with the notice of the tools before 0.7.2: its body is compared, its envelope is not
    checkSigned(v, envelope(v, body, recipient)); n++;
  }
}
{   // typed node keys (spec/node-keys.md)
  const d = load("node-keys.json"), hex = ZBC.bytesToHex, un = ZBC.hexToBytes, words = /a node's (name|own account)/;
  for (const c of d.account_texts) {   // a node's name is no account
    if (c.account) assert.equal(hex(ZBC.parseAccount(c.text, c.chain).bytes), hex(ZBC.parseAddress(c.text, c.chain).bytes), c.case);
    else { assert.throws(() => ZBC.parseAccount(c.text, c.chain), words, c.case); assert.throws(() => ZBC.escrowBytes({ approver: c.text, commission: 0, timeout: 1 }), words, c.case); }
    n++;
  }
  for (const k of d.keys) { const key = ZBC.nodeKeyFromTyped(k.typed_key); assert.deepEqual([hex(key.hash), key.name, hex(key.accountBytes)], [k.key_hash, k.name, k.node_account]); n++; }
  for (const i of d.invalid.typed_keys) { assert.throws(() => ZBC.nodeKeyFromTyped(i.typed_key), Error, i.case); n++; }
  for (const i of d.invalid.secret_texts) { assert.throws(() => ZBC.nodeKeyPair(i.text), Error, i.case); n++; }
  for (const g of d.proof_lines) { const p = ZBC.readNodeProof(g.line); assert.deepEqual([hex(p.key.typed), hex(p.proof)], [g.typed_key, g.message + g.signature], g.case); assert.equal(ZBC.writeNodeProof(p.key, p.proof), g.line); n++; }
  for (const i of d.invalid.proof_lines) { assert.throws(() => ZBC.readNodeProof(i.line), Error, i.case); n++; }
  for (const c of d.proof_checks) {
    const p = ZBC.readNodeProof(c.line), check = () => ZBC.checkNodeProof(p, un(c.account), c.tip_height);
    if (c.exit_code) assert.throws(check, (e) => e.code === c.exit_code, c.case); else { check(); assert.equal(p.verifiedHere, c.proof_verified, c.case); }
    n++;
  }
  for (const c of d.chain_info) { assert.equal(ZBC.typedNodeKeys(c.info, c.fee_params), c.typed_node_keys, c.case); n++; }
  // a point of small order is no key and no R, whatever its sign bit (spec/signing.md 1a)
  assert.deepEqual([...ZBC.ED25519_SMALL_ORDER].sort(), [...d.small_order_points].sort());
  for (const key of d.small_order_points) for (const r of d.small_order_points) for (const m of ["pay me everything", "pay me nothing"]) {
    assert.equal(ZBC.ed25519Verify(ZBC.utf8(m), ZBC.concat(un(r), new Uint8Array(32)), un(key)), false, key + " " + r); n++;
  }
}
{   // what the library has beside the bodies (spec/commands.md), and what a page needs of the client
  const g = ZBC.hexToBytes("ab".repeat(32)), a = ZBC.keyPairFromSeed("11".repeat(32)), b = ZBC.keyPairFromSeed("22".repeat(32));
  for (const name of ["build", "readBatch", "batchBody", "senderEntry", "groupConsentDigest", "cancelPendingDigest", "voucherQr", "parseVoucherQr", "checkWalletNotice", "judgePost",
                      "parseAccount", "nodeUrl", "runHelper", "readJson", "withoutTypedKeys", "Client"]) assert.equal(typeof ZBC[name], "function", name);
  assert.equal(ZBC.senderEntry(g, a.accountBytes, b.accountBytes).length, 32);
  assert.equal(ZBC.cancelPendingDigest(g, g, 1700000000).length, 32);
  const qr = ZBC.voucherQr(g, a.seed);
  assert.deepEqual([ZBC.parseVoucherQr(qr).chain, ZBC.bytesToHex(ZBC.parseVoucherQr(qr).seed)], ["abababab", "11".repeat(32)]);
  assert.equal(ZBC.readBatch("send-zbc-batch", "f", ZBC.utf8(`${b.address},5\n`)).length, 1);
  assert.deepEqual(ZBC.readBatch("send-zbc-batch", "f", ZBC.concat(Uint8Array.of(0xef, 0xbb, 0xbf), ZBC.utf8(`"${b.address}","5"\r\n`))), ZBC.readBatch("send-zbc-batch", "f", ZBC.utf8(`${b.address},5\n`)));
  assert.throws(() => ZBC.batchBody("send-zbc-batch", [{ line: 1, token: 0n, recipient: new Uint8Array(256), amount: 1n }]), RangeError);   // a length is never cut
  assert.throws(() => ZBC.answeredHolder({ holder: "ab".repeat(256) }, "holder"), (e) => e.code === 1);
  assert.throws(() => ZBC.readBatch("send-zbc-batch", "f", ZBC.utf8(`${ZBC.nodeKeyPair("ed25519:" + "22".repeat(32)).address},5\n`)), /f line 1: a node's own account/);
  assert.deepEqual(ZBC.nodeUrl("HTTP://h:80/prefix/"), { url: "http://h:80/prefix", refused: "" });
  assert.ok(ZBC.nodeUrl("file:///x").refused.includes("is neither http:// nor https://"));
  assert.ok(ZBC.urlMayBeAKey("3a7c".repeat(16)) && ZBC.nodeUrl("3a7c".repeat(16)).refused.includes("names no machine"));
  assert.throws(() => ZBC.readJson('{"a": NaN}'), SyntaxError);
  assert.throws(() => ZBC.readJson('{"a": "\\ud800", "a": 1}'), SyntaxError);
  assert.equal(ZBC.readJson('{"a": 18446744073709551615}').a, 18446744073709551615n);
  assert.deepEqual([ZBC.COMMANDS.length, ZBC.HELPERS.size], [86, 10]);
  assert.ok(ZBC.COMMAND_BY_NAME.has("register-relay") && ZBC.REGISTRY_KEY_PROOF["register-relay"]);
  n += 16;
}
{   // a command an example of a README names is a command
  let named = 0;
  for (const readme of [path.join(__dirname, "README.md"), path.join(__dirname, "..", "ts", "README.md")])
    for (const m of fs.readFileSync(readme, "utf8").matchAll(/COMMAND_BY_NAME\.get\("([^"]+)"\)/g)) { assert.ok(ZBC.COMMAND_BY_NAME.has(m[1]), `${path.basename(path.dirname(readme))}/README.md names the command ${m[1]}: there is none`); named++; n++; }
  assert.ok(named >= 2);
}
for (const s of load("encryption.json").sealed) { const f = ZBC.seal(ZBC.hexToBytes(s.plaintext_hex), ZBC.hexToBytes(s.recipient_public_key), ZBC.hexToBytes(s.ephemeral_secret_key)); assert.equal(ZBC.bytesToHex(f), s.message_field); assert.equal(ZBC.bytesToHex(ZBC.openSealed(f, ZBC.hexToBytes(s.recipient_seed))), s.plaintext_hex); n++; }
for (const s of load("encryption.json").samples) { assert.equal(ZBC.bytesToHex(ZBC.openSealed(ZBC.hexToBytes(s.message_field), ZBC.hexToBytes(s.recipient_seed))), s.plaintext_hex); n++; }
// The client of this file asks with fetch and nothing else: a stand-in node on this machine answers it, so that the rules of
// ../spec/api.md are run in the file a page loads: no redirect is followed, an answer cut short of its length or longer than
// 4 MiB is no answer, and an acceptance names the transaction.
async function askANode() {
  const net = require("node:net");
  const info = JSON.stringify({ signing_version: 2, genesis_hash: "ab".repeat(32) });
  const a = ZBC.keyPairFromSeed("11".repeat(32)), b = ZBC.keyPairFromSeed("22".repeat(32));
  const tx = ZBC.signTransaction({ type: 1, timestamp: 1700000000n, sender: a.accountBytes, recipient: b.accountBytes, fee: 1000n, body: ZBC.sendZbcBody(5n) }, a, ZBC.signingContext("ab".repeat(32)));
  const mine = ZBC.bytesToHex(tx.hash), asked = [];
  let url = "";
  const server = net.createServer((socket) => {
    socket.on("error", () => undefined);
    let got = Buffer.alloc(0), done = false;
    socket.on("data", (chunk) => {
      got = Buffer.concat([got, chunk]);
      const end = got.indexOf("\r\n\r\n");
      if (done || end < 0) return;
      const head = got.subarray(0, end).toString("latin1");
      if (got.length < end + 4 + Number(/\r\ncontent-length: *([0-9]+)/i.exec(head)?.[1] ?? "0")) return;
      done = true;
      const [method, route] = head.split("\r\n")[0].split(" "), how = route.split("/")[1];
      asked.push(`${method} ${route}`);
      const say = (status, body, more = "", declared = Buffer.byteLength(body)) => socket.end(`HTTP/1.1 ${status} X\r\nContent-Type: application/json\r\n${more}Content-Length: ${declared}\r\nConnection: close\r\n\r\n${body}`);
      if (how === "moved") return say(302, "", `Location: ${url}/whole/${route.split("/").slice(2).join("/")}\r\n`);
      if (method === "POST") return say(200, how === "none" ? '{"status": "staging"}' : `{"status": "staging", "transaction_hash": "${mine}"}`);
      if (how === "short") return say(200, info, "", info.length + 40);
      if (how === "long") return say(200, info + " ".repeat(ZBC.ANSWER_LIMIT + 1 - info.length));
      return say(200, info);
    });
  });
  await new Promise((r) => server.listen(0, "127.0.0.1", r));
  url = `http://127.0.0.1:${server.address().port}`;
  const refused = async (run, code, what) => {
    let e = null;
    try { await run(); } catch (x) { e = x; }
    assert.ok(e instanceof ZBC.ToolError && e.code === code, `${what}: ${e ? e.message : "taken, not refused"}`);
    n++;
    return e;
  };
  try {
    const ctx = await new ZBC.Client(url + "/whole").signingRule();
    assert.deepEqual([ctx.version, ZBC.bytesToHex(ctx.genesisHash)], [2, "ab".repeat(32)]); n++;
    assert.equal((await new ZBC.Client(url + "/whole").submitOrRaise(tx.payload, mine)).transaction_hash, mine); n++;
    await refused(() => new ZBC.Client(url + "/none").submitOrRaise(tx.payload, mine), 6, "a 200 that names no transaction");
    await refused(() => new ZBC.Client(url + "/short").signingRule(), 3, "node/info short of its length");
    assert.ok((await refused(() => new ZBC.Client(url + "/long").signingRule(), 3, "node/info of 4 MiB and a byte")).message.includes("longer than 4 MiB"));
    asked.length = 0;
    assert.equal((await refused(() => new ZBC.Client(url + "/moved").signingRule(), 3, "node/info that moved")).extra.http_code, 302);
    const sent = await refused(() => new ZBC.Client(url + "/moved").submitOrRaise(tx.payload, mine), 3, "a submission that moved");
    assert.ok(sent.message.includes(`answered a redirect (HTTP 302 to ${url}/whole/api/v1/transactions) and took nothing`), sent.message);
    assert.deepEqual(asked, ["GET /moved/api/v1/node/info", "POST /moved/api/v1/transactions"]); n++;   // nothing was asked of the address the redirect names
  } finally { server.close(); }
}
assert.throws(() => ZBC.utf8("\ud800"), /half of a surrogate pair/); n++;   // no text is signed as another one
assert.ok(ZBC.nodeUrl("http://" + "ab".repeat(16) + "\u00ad" + "ab".repeat(16)).refused.includes("64 hex characters")); n++;
everyType().then(askANode).then(() => console.log(`js/zbc.js: ${n} vector checks passed`), (e) => { console.error(e); process.exit(1); });
