// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/** The commands that send no transaction (spec/helpers.json; what each does: spec/commands.md 12). */
import { sign, verify } from "./crypto/ed25519.js";
import { sha3_256 } from "./crypto/sha3.js";
import { parseAccount, parseKey32 } from "./address.js";
import { Client } from "./api.js";
import { encodeField } from "./body.js";
import { accountOf, AnswerKind, answeredHolder, ENTRY_NEEDS_CHAIN, needGenesis, noAnswer, ofKinds, senderEntry } from "./commands.js";
import { REGISTRY_KEY_PROOF, registryKeyProofMessage } from "./custom.js";
import { errorClassOf, ExitCode, usage } from "./errors.js";
import { COMMAND_BY_NAME } from "./generated/commands.js";
import { keyPairFromSeed } from "./keys.js";
import { publicKeyOfAddress } from "./message.js";
import { SigningContext } from "./transaction.js";
import { ByteWriter, bytesToHex, concat, hexToBytes, isHex, utf8 } from "./util/bytes.js";
import { isObject, Json, lineJson, readJson, stringifyJson } from "./util/json.js";
import { stripOf } from "./util/text.js";

/** The exit code, the JSON answer and the text of --verbose. */
export interface Answer { code: number; out: Record<string, unknown>; verbose: string }
/** What a helper needs of the machine it runs on. */
export interface HelperOptions {
  client: Client;
  /** The chain signed for, asked only when the helper needs it. */
  context: () => Promise<SigningContext>;
  offline?: boolean;
  chain?: string;
  timestamp: bigint | number;
  /** The bytes of a file named on the command line; throws when it cannot be read. */
  readFile?: (name: string) => Uint8Array;
  /** The clock, in seconds; the machine's when absent. */
  now?: number;
}
const has = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);
const str = (v: unknown): string => (typeof v === "string" ? v : v === undefined || v === null ? "" : typeof v === "object" ? lineJson(v) : String(v));

function two(v: Record<string, string>, a: string, b: string, chain: string): [Uint8Array, Uint8Array] {
  return [accountOf(v[a], chain, "not an address: " + v[a]), accountOf(v[b], chain, "not an address: " + v[b])];
}

function entryOf(command: string, ctx: SigningContext, holder: Uint8Array, sender: Uint8Array): Answer {
  const genesis = needGenesis(ctx, ENTRY_NEEDS_CHAIN);
  const entry = bytesToHex(senderEntry(genesis, holder, sender));
  const out: Record<string, unknown> = { holder: bytesToHex(holder), sender: bytesToHex(sender), genesis_hash: bytesToHex(genesis), entry };
  if (command === "block-entry") {
    out.property = "block:funds:" + entry;
    return { code: 0, out, verbose: `Entry:    ${entry}\nProperty: block:<kind>:${entry}\n` };
  }
  out.accept_property = "senders:accept:" + entry; out.refuse_property = "senders:refuse:" + entry;
  return { code: 0, out, verbose: `Entry:   ${entry}\nAccept:  ${out.accept_property}\nRefuse:  ${out.refuse_property}\n` };
}

async function check(command: string, v: Record<string, string>, client: Client, chain: string): Promise<Answer> {
  const [recipient, sender] = two(v, "recipient", "sender", chain);
  if (command === "sender-list-check") {
    const j = await client.getOrRaise(`/api/v1/accounts/${bytesToHex(recipient)}/sender-list/check?sender=${bytesToHex(sender)}`);
    const ok = j.accepted === true;
    return { code: ok ? 0 : ExitCode.rejected, out: j, verbose: `${ok ? "ACCEPTED" : "REFUSED"} (${str(j.mode)}): ${str(j.reason)}\n` };
  }
  const kind = v.type || "1";
  if (!/^[0-9]+$/.test(kind)) throw usage("the type is a transaction type number");
  const j = await client.getOrRaise(`/api/v1/accounts/${bytesToHex(recipient)}/block-lines/check?sender=${bytesToHex(sender)}&type=${kind}`);
  const blocked = j.blocked === true;
  return { code: blocked ? ExitCode.rejected : 0, out: j, verbose: `${blocked ? "BLOCKED: " : "ARRIVES: "}${str(j.reason)}\n` };
}

async function show(command: string, v: Record<string, string>, o: HelperOptions): Promise<Answer> {
  const lists = command === "sender-list-show", chain = o.chain ?? "";
  const account = accountOf(v.account, chain, "not an address: " + v.account);
  const route = lists ? "sender-list?limit=2001" : "block-lines?limit=2000", member = lists ? "entries" : "lines";
  const kinds: Record<string, AnswerKind> = lists ? { list: "text", entry: "text" } : { action: "text", kind: "text", who: "text" };
  let rows: { [key: string]: Json }[] = [];
  let out: Record<string, unknown> | null = null;
  let after = "";
  for (let page = 0; page < 10; page++) {
    const p = await o.client.getOrRaise(`/api/v1/accounts/${bytesToHex(account)}/${route}${after ? "&after=" + after : ""}`);
    if (!out || Object.keys(out).length === 0) out = { ...p };
    const listed = p[member] ?? [];   // not there: no rows. Anything but a list of objects with these kinds says nothing, and is never shown as an empty list
    if (!Array.isArray(listed) || !listed.every((row) => ofKinds(row, kinds))) throw noAnswer("list");
    rows = rows.concat(listed as { [key: string]: Json }[]);
    if (typeof p.next !== "string") break;
    after = p.next;
  }
  const answer = out ?? {};
  answer[member] = rows;
  delete answer.next;
  if (has(v, "--test")) {
    const genesis = needGenesis(await o.context(), ENTRY_NEEDS_CHAIN);
    let content: Uint8Array;
    try {
      if (!o.readFile) throw new Error("no file can be read here");
      content = o.readFile(v["--test"]);
    } catch { throw usage("--test: cannot read " + v["--test"]); }
    const addresses = new TextDecoder("utf-8", { ignoreBOM: true }).decode(content).split("\n").map((x) => stripOf(x, " \t\r"));
    const holder = answeredHolder(answer, "holder");   // an entry made for another holder says nothing of this list
    const tested: Record<string, unknown>[] = [];
    for (const text of addresses) {
      if (!text || text[0] === "#") continue;
      let entry: string;
      try { entry = bytesToHex(senderEntry(genesis, holder, parseAccount(text, chain).bytes)); } catch { tested.push({ address: text, error: "not an address" }); continue; }
      const row: Record<string, unknown> = { address: text, entry };
      if (lists) {
        const on = rows.filter((r) => r.entry === entry).map((r) => r.list);
        row.on_accept_list = on.includes("accept"); row.on_refuse_list = on.some((x) => x !== "accept");
      } else row.lines = rows.filter((r) => r.who === entry).map((r) => `${str(r.action)} ${str(r.kind)}`);
      tested.push(row);
    }
    answer.tested = tested;
  }
  return { code: 0, out: answer, verbose: stringifyJson(answer, 2) + "\n" };
}

async function storageDuty(v: Record<string, string>, client: Client): Promise<Answer> {
  let node = v.node ?? "";
  if (has(v, "--node")) {
    if (node && node !== v["--node"]) throw usage("the node is named twice (an argument and --node)");
    node = v["--node"];
  }
  if (node.startsWith("ZNK_")) {
    try { node = bytesToHex(parseKey32(node)); } catch (e) { throw usage(`--node: ${(e as Error).message}`); }
  }
  if (node && !/^[0-9]+$/.test(node) && !isHex(node, 64)) throw usage("--node must be a node id, its ZNK_ name or its key hash (64 hex): " + node);
  const j = await client.getOrRaise("/api/v1/storage/duty" + (node ? "?node=" + node : ""));
  return { code: 0, out: j, verbose: stringifyJson(j, 2) + "\n" };
}

export const CANCEL_AT_A_GATEWAY = "this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080";

/** What the sender of a pending transaction signs to have one node drop it. */
export function cancelPendingDigest(genesisHash: Uint8Array, transactionHash: Uint8Array, timestamp: bigint | number): Uint8Array {
  return sha3_256(concat(utf8("ZBC-CANCEL-v2"), genesisHash, transactionHash, new ByteWriter().i64(timestamp).finish()));
}

async function cancelPending(v: Record<string, string>, o: HelperOptions): Promise<Answer> {
  if (!isHex(v.sender_privkey, 64)) throw usage("sender_privkey must be 64 hex characters (a 32-byte private key)");
  const kp = keyPairFromSeed(v.sender_privkey);
  if (!isHex(v.transaction_hash, 64)) throw usage("transaction hash must be 64 hex characters");
  if (o.offline)
    throw usage("cancel-pending asks a node to drop a transaction it holds, so it does not run --offline: run it without --offline, against the node that holds the transaction");
  const genesis = needGenesis(await o.context(), "the cancel request is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
  const txHash = v.transaction_hash.toLowerCase(), timestamp = BigInt(o.timestamp);
  const digest = cancelPendingDigest(genesis, hexToBytes(txHash), timestamp);
  const signature = sign(digest, kp.seed);
  const { status, body } = await o.client.cancelPending(txHash, signature, timestamp);
  const code = status === 200 ? 0 : status === 404 ? ExitCode.not_found : status === 403 ? ExitCode.verify_failed : status >= 500 ? ExitCode.node_busy : ExitCode.rejected;
  const out: Record<string, unknown> = isObject(body) ? { ...body } : { raw: body };
  Object.assign(out, { http_code: status, timestamp, digest: bytesToHex(digest), signature: bytesToHex(signature) });
  if (status === 405) out.hint = CANCEL_AT_A_GATEWAY;   // a gateway: the way out is named, in the answer and for a person on standard error
  return { code, out, verbose: `Signed at: ${timestamp}\nDigest:    ${bytesToHex(digest)}\n${lineJson(body)}\n` };
}

async function registrationProof(v: Record<string, string>, o: HelperOptions): Promise<Answer> {
  const kind = v.kind;
  if (kind !== "gateway" && kind !== "relay") throw usage(`kind must be gateway or relay, got "${kind}"`);
  let owner;
  try { owner = parseAccount(v.owner); } catch (e) { throw usage(`owner: ${(e as Error).message}`); }
  const domain = v.domain, url = v.url;
  let gateway = v.gateway_key ?? "";
  if (utf8(domain).length < 1 || utf8(domain).length > 256) throw usage("domain length must be 1-256");
  if (utf8(url).length < 1 || utf8(url).length > 1024) throw usage("url length must be 1-1024");
  if (kind === "gateway" && gateway) throw usage("a gateway's registration names no gateway key: leave gateway_key empty");
  if (kind === "relay" && !gateway) throw usage("a relay's registration names the gateway it serves: give gateway_key");
  if (kind === "relay") {
    try { gateway = bytesToHex(parseKey32(gateway)); } catch (e) { throw usage(`gateway_key: ${(e as Error).message}`); }
  }
  if (!v.registered_privkey) throw usage(`the ${kind} key's private key signs the proof: set ZBC_REGISTERED_KEY or pass - to read it from stdin`);
  if (!isHex(v.registered_privkey, 64)) throw usage("registered_privkey: Private key must be 64 hex characters (32 bytes)");
  const kp = keyPairFromSeed(v.registered_privkey);
  const genesis = needGenesis(await o.context(), "the key proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1");
  const registration: Record<string, string> = { [`${kind}_key`]: bytesToHex(kp.publicKey) };
  if (kind === "relay") registration.gateway_key = gateway;
  registration.domain = domain; registration.url = url;
  const def = COMMAND_BY_NAME.get("register-" + kind)!;
  const tag = REGISTRY_KEY_PROOF[def.command].tag;
  const body = concat(...def.body.filter((f) => f.name !== "key_proof").map((f) => encodeField(f, registration, { sender: kp })));
  const message = registryKeyProofMessage(tag, genesis, owner.bytes, body);
  const proof = bytesToHex(sign(message, kp.seed));
  registration.key_proof = proof;
  const out = { success: true, kind, tag, genesis_hash: bytesToHex(genesis), owner: owner.display, owner_account_hex: bytesToHex(owner.bytes),
                registered_key: bytesToHex(kp.publicKey), signed_message_bytes: message.length, proof, registration };
  return { code: 0, out, verbose: `Key proof:    ${proof}\nRegistration: ${lineJson(registration)}\n(the owner adds sender_privkey and sends it: zbc-cli register-${kind} --json-input)\n` };
}

// ---- the wallet's update notice --------------------------------------------------------------------

const NOTICE_FUTURE_SLACK = 600n, MILLISECONDS_FROM = 100000000000n;

/** An account as its 64-hex key, from ZBC_..., 64 hex or 72 hex; "" when it is none of those. */
function publisherKey(text: unknown): string {
  if (typeof text !== "string") return "";
  if (text.startsWith("ZBC_")) {
    const key = publicKeyOfAddress(text);
    return key ? bytesToHex(key) : "";
  }
  let h = text.toLowerCase();
  if (h.length === 72 && h.startsWith("00000000")) h = h.slice(8);
  return isHex(h, 64) ? h : "";
}

function httpsAddress(u: string): boolean {
  if (u.length > 512 || !u.startsWith("https://")) return false;
  for (const c of u) { const o = c.codePointAt(0)!; if (!(o > 0x20 && o < 0x7f) || "\"'\\<>`".includes(c)) return false; }
  const rest = u.slice(8), host = rest.split(/[/?#]/)[0];
  return !["", "/", ":", "@"].includes(rest.slice(0, 1)) && host !== "" && !host.includes("@");
}

/**
 * The newest wallet.release the publisher set on itself: `verdict` "ok" with the notice's fields, "none" or "refused" with
 * the reason. `answer` is the node's answer as `readJson` gives it, `now` the clock in seconds.
 */
export function checkWalletNotice(answer: unknown, publisher: string, now: number | bigint): { verdict: "ok" | "none" | "refused"; fields: Record<string, unknown> } {
  const refused = (why: string): { verdict: "refused"; fields: Record<string, unknown> } => ({ verdict: "refused", fields: { reason: why } });
  const key = publisherKey(publisher);
  if (!key) return refused("the publisher is not an account address");
  if (isObject(answer) && "found" in answer && !("datasets" in answer)) {
    if (typeof answer.found !== "boolean") return refused("the node's answer is not one row");
    if (answer.found && !(publisherKey(answer.setter) === key && key === publisherKey(answer.recipient)))
      return refused(`the node answered a row the publisher did not set on itself (setter ${[...str(answer.setter || "")].slice(0, 16).join("")}…): not the publisher's notice`);
    answer = { datasets: answer.found ? [answer] : [] };
  }
  if (!isObject(answer) || !Array.isArray(answer.datasets)) return refused("the node's answer holds no datasets list");
  let newest: { [key: string]: Json } | null = null, tie = false, others = 0;
  const valueOf = (row: { [key: string]: Json }): string => ("value" in row ? lineJson(row.value) : "\"\"");
  for (const row of answer.datasets) {
    if (!isObject(row) || row.property !== "wallet.release") continue;
    if (publisherKey(row.setter) !== key) { others++; continue; }
    const height = row.height;
    if (typeof height !== "bigint" || height < 0n || height >= 1n << 63n) continue;   // as if the row were not there
    if (newest === null || height > (newest.height as bigint)) { newest = row; tie = false; }
    else if (height === newest.height && valueOf(row) !== valueOf(newest)) tie = true;
  }
  if (newest === null) return { verdict: "none", fields: { reason: "no wallet.release set by the publisher" + (others ? ` (${others} row(s) set by other accounts ignored)` : "") } };
  if (tie) return refused("two different notices set at one height");
  let n: Json | undefined;
  try { n = typeof (newest.value ?? "") === "string" ? readJson((newest.value ?? "") as string) : undefined; } catch { n = undefined; }
  if (!isObject(n)) return refused("the notice is not a JSON object");
  const field = (k: string): string => (typeof (n as { [key: string]: Json })[k] === "string" ? (n as { [key: string]: Json })[k] as string : "\x01");
  const version = field("version"), sha256 = field("sha256"), url = field("url"), sig = field("sig");
  const published = n.published;
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,31}$/.test(version)) return refused("the notice's version is not a version");
  if (!isHex(sha256, 64)) return refused("the notice's sha256 is not 64 hex");
  if (!httpsAddress(url)) return refused("the notice's url is not an https address");
  if (typeof published !== "bigint" || published <= 0n) return refused("the notice's published is not a time");
  if (published >= MILLISECONDS_FROM) return refused("the notice's published time reads as milliseconds, not seconds");
  if (published > BigInt(now) + NOTICE_FUTURE_SLACK) return refused(`the notice is published ${published - BigInt(now)} s after this box's clock (more than 10 minutes ahead)`);
  if (!isHex(sig, 128)) return refused("the notice carries no signature");
  const text = `ZBC-UPDATE-NOTICE-v1|${version}|${sha256.toLowerCase()}|${url}|${published}`;
  if (!verify(utf8(text), hexToBytes(sig), hexToBytes(key))) return refused("the notice's signature is not the publisher's");
  return { verdict: "ok", fields: { version, sha256: sha256.toLowerCase(), url, published, height: newest.height } };
}

function verifyWalletNotice(v: Record<string, string>, o: HelperOptions): Answer {
  const name = v.answer_file;
  let content: Uint8Array;
  try {
    if (!o.readFile) throw new Error("no file can be read here");
    content = o.readFile(name);
  } catch { throw usage("cannot read the answer file " + name); }
  if (content.length > 16 * 1024 * 1024) throw usage("the answer file is larger than 16 MiB");
  let answer: Json | undefined;
  try { answer = readJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(content)); } catch { answer = undefined; }
  const { verdict, fields } = checkWalletNotice(answer, v.publisher, o.now ?? Math.floor(Date.now() / 1000));
  const code = verdict === "ok" ? 0 : verdict === "none" ? ExitCode.not_found : ExitCode.verify_failed;
  const out = { success: verdict === "ok", verdict, exit_code: code, error_class: errorClassOf(code), ...fields };
  const line = verdict === "ok" ? `ok ${fields.version} ${fields.sha256} ${fields.published} ${fields.height} ${fields.url}` : `${verdict} ${fields.reason}`;
  return { code, out, verbose: line + "\n" };
}

/** Run one command of spec/helpers.json. */
export async function runHelper(command: string, v: Record<string, string>, o: HelperOptions): Promise<Answer> {
  const chain = o.chain ?? "";
  if (command === "sender-list-entry" || command === "block-entry") {
    const [holder, sender] = two(v, "holder", "sender", chain);
    return entryOf(command, await o.context(), holder, sender);
  }
  if (command === "registration-proof") return registrationProof(v, o);
  if (command === "verify-wallet-notice") return verifyWalletNotice(v, o);
  if (command === "cancel-pending") return cancelPending(v, o);
  if (o.offline) throw usage(command + " reads the node; it does not run --offline");
  if (command === "sender-list-check" || command === "block-check") return check(command, v, o.client, chain);
  if (command === "sender-list-show" || command === "block-show") return show(command, v, o);
  if (command === "storage-duty") return storageDuty(v, o.client);
  throw new Error("no such helper: " + command);
}
