// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/**
 * The commands of spec/commands.md whose body, recipient or answer a table row cannot say.
 *
 * `build` makes one transaction's parts; what a node has to say first is asked through the Client given, and offline (no
 * Client) nothing is asked. The refusals are those of the C++ tools, with their words.
 */
import { sign } from "./crypto/ed25519.js";
import { sha3_256 } from "./crypto/sha3.js";
import { NodeAccountError, parseAccount } from "./address.js";
import { Client } from "./api.js";
import { parseInteger, shown } from "./body.js";
import { ExitCode, longestHexRun, noteTyped, ToolError, usage, withoutTypedKeys } from "./errors.js";
import { KeyPair, keyPairFromSeed } from "./keys.js";
import { EscrowTerms, SigningContext, TransactionType } from "./transaction.js";
import { TxDef } from "./spec.js";
import { ByteWriter, bytesToHex, concat, hexToBytes, isHex, utf8 } from "./util/bytes.js";
import { isObject, Json, readJson } from "./util/json.js";
import { stripOf, words } from "./util/text.js";

const SETUP_ACCOUNT_DATASET = 3, REMOVE_ACCOUNT_DATASET = 259;

/** One transaction's parts. `fee`: what is paid when the caller gave no fee; null = the default fee. */
export interface Built {
  type: number;
  recipient: Uint8Array;
  body: Uint8Array;
  extra: Record<string, unknown>;
  escrow?: EscrowTerms | null;
  fee?: bigint | null;
  /** The default fee is paid so many times (one per line, payment or voucher). */
  feeTimes?: number;
}
const NONE = new Uint8Array();
const built = (type: number, recipient: Uint8Array, body: Uint8Array, extra: Record<string, unknown> = {}, more: Partial<Built> = {}): Built =>
  ({ type, recipient, body, extra, escrow: null, fee: null, feeTimes: 1, ...more });

// ---- what several commands share -------------------------------------------------------------------

/** The typed account of an address in any form; a node's name and anything else are a usage error. */
export function accountOf(text: string, chain: string, refusal: string, role = ""): Uint8Array {
  try { return parseAccount(text, chain, role).bytes; } catch (e) {
    if (e instanceof NodeAccountError) throw usage(e.message);
    throw usage(refusal);
  }
}

const I64_MAX = (1n << 63n) - 1n;
function whole(text: string, name: string, least = 0n, most = I64_MAX): bigint {
  const n = parseInteger(text, "int64", name);
  if (text.startsWith("-") && least >= 0n) throw usage(`${name} must not be negative, got: ${text}`);   // the minus, not the value: -0 too (cli-contract.md 7)
  if (n < least || n > most) throw usage(`${name} must be between ${least} and ${most}`);
  return n;
}
const str8 = (b: Uint8Array): Uint8Array => new ByteWriter().u8(b.length).bytes(b).finish();
const str16 = (b: Uint8Array): Uint8Array => new ByteWriter().u16(b.length).bytes(b).finish();
const str32 = (b: Uint8Array): Uint8Array => new ByteWriter().u32(b.length).bytes(b).finish();
const u64 = (v: bigint | number): Uint8Array => new ByteWriter().i64(v).finish();
const u32 = (v: bigint | number): Uint8Array => new ByteWriter().u32(Number(v)).finish();
const printable = (s: string): boolean => /^[\x20-\x7e]*$/.test(s);
const has = (o: object, k: string): boolean => Object.prototype.hasOwnProperty.call(o, k);

export function needGenesis(ctx: SigningContext, words: string): Uint8Array {
  if (ctx.version !== 2 || ctx.genesisHash.length !== 32) throw usage(words);
  return ctx.genesisHash;
}

/** The kinds a member of a node's answer can be asked to have: a text, a whole number of 64 bits, true or false. */
export type AnswerKind = "text" | "whole" | "bool";
const I64_MIN = -(1n << 63n);

/**
 * Whether the members of a node's answer are of the kinds the node writes. A member that is not there says nothing. What a
 * command signs is read from an answer only when this holds (commands.md, the preface): a number is a JSON integer of 64 bits,
 * never a text, a fraction or true, and nothing is cut to fit.
 */
export function ofKinds(row: unknown, kinds: Record<string, AnswerKind>): row is { [key: string]: Json } {
  if (!isObject(row)) return false;
  for (const name of Object.keys(kinds)) {
    if (!has(row, name)) continue;
    const x = row[name], kind = kinds[name];
    if (kind === "whole" ? !(typeof x === "bigint" && x >= I64_MIN && x <= I64_MAX) : kind === "text" ? typeof x !== "string" : typeof x !== "boolean") return false;
  }
  return true;
}

export const noAnswer = (about: string): ToolError => new ToolError(ExitCode.internal, `the node's answer about the ${about} is not the expected JSON`);

/**
 * The fee a node names for a claim (commands.md 4.2) or a reply (5): the first of `members` its answer holds, a whole number
 * a fee can be. Anything else is no answer, and nothing is signed with it.
 */
export function namedFee(answer: { [key: string]: Json }, members: readonly string[], about: string): bigint {
  const name = members.find((m) => has(answer, m));
  const fee = name === undefined ? undefined : answer[name];
  if (typeof fee !== "bigint" || fee < 0n || fee > I64_MAX) throw noAnswer(about);
  return fee;
}
/** A value of a node's answer as the text an error or a comparison uses. */
function said(v: unknown): string {
  return typeof v === "string" ? v : v === undefined || v === null ? "" : typeof v === "bigint" || typeof v === "number" ? String(v) : v === true ? "True" : v === false ? "False" : JSON.stringify(v);
}

// ---- small checks of generic commands (spec/commands.md 1) -----------------------------------------

/** What a row does not say: an order's expiry lies ahead, an on-chain path begins with /, a spending limit has its window. */
export function checkValues(command: string, params: Record<string, string>, timestamp: bigint | number): void {
  if (command === "swap-create" || command === "order-place" || command === "place-stop-order") {
    const expiry = BigInt(params.expiry || "0");
    const market = command === "order-place" && (BigInt(params.flags || "0") & 1n) === 1n;   // a market order never rests: its expiry does nothing
    if (expiry !== 0n && expiry <= BigInt(timestamp) && !market)
      throw usage(`expiry ${expiry} is not after the transaction's time ${timestamp}: it is a Unix time in seconds (for example now + 3600), 0 = until cancelled`);
  }
  if ((command === "dfs-create-file" || command === "dfs-update-file" || command === "dfs-delete-file") && !params.path.startsWith("/")) throw usage("path must start with /");
  if (command === "set-member-permissions" && BigInt(params.spend_limit || "0") > 0n && BigInt(params.period_blocks || "0") === 0n)
    throw usage("period_blocks is required with a spend_limit");
}

// ---- batches from a file (3) -----------------------------------------------------------------------

export const BATCH_MAX: Record<string, number> = { "send-zbc-batch": 25, "transfer-token-batch": 32 };
export const BATCH_MAX_LINES = 10000;
export interface BatchAction { line: number; token: bigint; recipient: Uint8Array; amount: bigint }

/** A spreadsheet puts double quotes around a field: one pair is taken off a field of two characters or more. */
const unquoted = (field: string): string => (field.length > 1 && field[0] === '"' && field[field.length - 1] === '"' ? field.slice(1, -1) : field);

/**
 * A blank parts two fields: a private key with a blank in it (pasted from a wrapped line) is two of them, each too short to be
 * known as one. True when the line holds a run of 48 or more hex characters that only its blanks and tabs break.
 */
const blankBreaksAKey = (line: string): boolean => longestHexRun(line.replace(/[ \t]/g, "")) > longestHexRun(line);

/**
 * Every line of the file, checked: a bad line is a usage error that names it, and nothing is sent. A line counts as typed:
 * what may be a key in it, in whatever column, is not repeated.
 */
export function readBatch(command: string, name: string, content: Uint8Array, chain = ""): BatchAction[] {
  const tokens = command === "transfer-token-batch";
  const form = "expected " + (tokens ? "token_id,recipient,amount" : "recipient,amount");
  const acts: BatchAction[] = [];
  // a spreadsheet's byte-order mark: the three bytes at the very start of the file, and nowhere else
  if (content.length >= 3 && content[0] === 0xef && content[1] === 0xbb && content[2] === 0xbf) content = content.subarray(3);
  const lines = new TextDecoder("utf-8", { ignoreBOM: true }).decode(content).split("\n");
  for (let n = 1; n <= lines.length; n++) {
    const raw = lines[n - 1];
    const line = (raw.endsWith("\r") ? raw.slice(0, -1) : raw).replace(/^[ \t]+/, "");
    if (!line || line[0] === "#") continue;
    noteTyped(line);
    const f = line.split(/[,\t ]/).filter((x) => x).map(unquoted);
    try {
      if (f.length !== (tokens ? 3 : 2)) throw usage(`${form} (${f.length} fields given)`);
      const token = tokens ? parseInteger(f[0], "int64", "token_id") : 0n;
      if (tokens && token === 0n) throw usage("token_id 0 is ZBC: use send-zbc-batch");
      const to = tokens ? f[1] : f[0];
      const recipient = accountOf(to, chain, "invalid recipient " + to, "recipient");
      const amount = whole(f[f.length - 1], "amount");
      if (amount <= 0n) throw usage("amount must be > 0");
      acts.push({ line: n, token, recipient, amount });
    } catch (e) {
      if (!(e instanceof ToolError)) throw e;
      // asked only where a refusal is written: an Ethereum address, a blank and a long amount are a good line
      const why = blankBreaksAKey(line)
        ? form + "; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key"
        : withoutTypedKeys(e.message);
      throw usage(`${name} line ${n}: ${why}`);
    }
    if (acts.length > BATCH_MAX_LINES) throw usage(`${name}: more than ${BATCH_MAX_LINES} lines; split the file`);
  }
  if (acts.length === 0) throw usage(`${name}: no ${tokens ? "transfers" : "payments"} in the file`);
  return acts;
}

export function batchBody(command: string, acts: BatchAction[]): Uint8Array {
  const w = new ByteWriter().u16(acts.length);
  for (const a of acts) {
    if (command === "transfer-token-batch") w.i64(a.token);
    w.bytes(str8(a.recipient)).i64(a.amount);
  }
  return w.finish();
}

// ---- vouchers (4) ---------------------------------------------------------------------------------

export const VOUCHER_MIN_AMOUNT = 10000000;
export const VOUCHER_CREATE = 63, VOUCHER_CLAIM = 64;

/** A voucher's QR text. Whoever holds it can claim the voucher: it is a private key. */
export function voucherQr(genesisHash: Uint8Array, seed: Uint8Array): string {
  return `ZBCV1:${bytesToHex(genesisHash.slice(0, 4))}:${bytesToHex(seed)}`.toUpperCase();
}

/** The first 8 hex digits of the voucher's chain and the claim key's seed; a usage error that repeats nothing of the text. */
export function parseVoucherQr(text: string): { chain: string; seed: Uint8Array } {
  const m = /^zbcv1:([0-9a-f]{8}):([0-9a-f]{64})$/.exec(text.toLowerCase());
  if (!m || text.toLowerCase().length !== 79) throw usage("not a voucher's QR text (ZBCV1:<8 hex>:<64 hex>)");
  return { chain: m[1], seed: hexToBytes(m[2]) };
}

/** `entries`: each voucher's claim key (32 bytes, public) and amount. */
export function voucherCreateBody(lifetimeBlocks: bigint | number, tokenId: bigint | number, entries: { key: Uint8Array; amount: bigint | number }[]): Uint8Array {
  const w = new ByteWriter().u32(Number(lifetimeBlocks)).u16(entries.length);
  if (BigInt(tokenId) !== 0n) w.i64(tokenId);
  for (const e of entries) w.bytes(e.key).i64(e.amount);
  return w.finish();
}

export function checkVoucherAmount(amount: bigint, tokenId: bigint): void {
  if (tokenId !== 0n && amount <= 0n) throw usage("amount: a token voucher holds at least one step of its token");
  if (tokenId === 0n && amount < BigInt(VOUCHER_MIN_AMOUNT)) throw usage(`amount: a voucher holds at least ${VOUCHER_MIN_AMOUNT} units (0.1 ZBC)`);
}

/** The vouchers under a claim key a claim can be sent for now, in the node's order (open ones come first). */
export async function openVouchers(client: Client, claimKey: Uint8Array, createTxId = ""): Promise<{ [key: string]: Json }[]> {
  const found: { [key: string]: Json }[] = [];
  let why = "", listed = 0, cursor = "";
  for (let page = 0; page < 100; page++) {
    const { status, json: j } = await client.getJson(`/api/v1/vouchers/${bytesToHex(claimKey)}?limit=1000${cursor ? "&cursor=" + cursor : ""}`);
    if (status === 404) throw new ToolError(ExitCode.not_found, "no voucher is held under this claim key (never made, or finished and forgotten)");
    if (status !== 200) throw new ToolError(status >= 500 ? ExitCode.node_busy : ExitCode.rejected, `the node answered HTTP ${status} for the voucher`);
    if (!isObject(j) || !Array.isArray(j.vouchers)) throw noAnswer("voucher");
    let pastOpen = false;
    for (const c of j.vouchers) {
      // every member of its kind, or nothing is signed: a creation that was no number was claimed as the voucher of transaction 0
      if (!ofKinds(c, { create_tx_id: "text", status: "text", why_not: "text", claimable: "bool", blocks_left: "whole", amount: "whole", claim_yield: "whole" })) throw noAnswer("voucher");
      try { parseInteger(typeof c.create_tx_id === "string" ? c.create_tx_id : "", "int64", "create_tx_id"); } catch { throw noAnswer("voucher"); }
      listed++;
      if (!(c.status === "open" && ((c.blocks_left ?? 0n) as bigint) > 0n)) pastOpen = true;
      if (createTxId && c.create_tx_id !== createTxId) continue;
      if (c.claimable === true) found.push(c);
      else if (!why) why = said(c.why_not) || said(c.status) || "not claimable";
    }
    if (typeof j.next_cursor !== "string" || (createTxId ? found.length > 0 : pastOpen)) break;
    cursor = j.next_cursor;
    if (!/^[0-9a-f.-]*$/.test(cursor) || cursor.includes("\n")) throw new ToolError(ExitCode.internal, "the node's page cursor is not the expected text");
  }
  if (found.length === 0) {
    if (createTxId) throw new ToolError(ExitCode.rejected, "the voucher cannot be claimed now: " + (why || "no voucher of that creation under this key"));
    throw new ToolError(ExitCode.rejected, `no voucher under this claim key can be claimed now (${listed} listed${why ? "; the first: " + why : ""})`);
  }
  return found;
}

// ---- sender lists and blocking lines (10, 11) ------------------------------------------------------

/** The hash that stands for `sender` on the lists of `holder`, on one chain only. */
export function senderEntry(genesisHash: Uint8Array, holder: Uint8Array, sender: Uint8Array): Uint8Array {
  return sha3_256(concat(utf8("ZBC-SENDERS-1"), genesisHash, str8(holder), str8(sender)));
}

export const ENTRY_NEEDS_CHAIN = "an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)";
const isEntry = (s: string): boolean => s.length === 64 && /^[0-9a-f]+$/.test(s);

/** The account a node's answer names as the holder of a list, in hex: 1 to 255 bytes, its length is one byte in the entry's hash. An entry made for another holder does nothing and looks as if it did. */
export function answeredHolder(answer: { [key: string]: Json | unknown }, name: string): Uint8Array {
  const holder = has(answer, name) ? answer[name] : undefined;
  if (typeof holder !== "string" || holder === "" || !isHex(holder) || holder.length > 510) throw noAnswer("list");
  return hexToBytes(holder);
}

/** Whose list the key writes: --holder, else the node's answer for the key's account (its group for a member), else its own. */
export async function listHolder(v: Record<string, string>, sender: KeyPair, chain: string, client: Client | null): Promise<Uint8Array> {
  if (has(v, "--holder")) return accountOf(v["--holder"], chain, "--holder is not an address");
  if (!client) return sender.accountBytes;
  const me = bytesToHex(sender.accountBytes);
  const answer = await client.getOrRaise(`/api/v1/sender-list/entry?holder=${me}&sender=${me}`);
  return has(answer, "list_holder") ? answeredHolder(answer, "list_holder") : sender.accountBytes;   // a node without the member: the sender's own
}

async function senderList(command: string, v: Record<string, string>, sender: KeyPair, ctx: SigningContext, chain: string, client: Client | null): Promise<Built> {
  if (command === "sender-list-mode") {
    const mode = v.mode;
    if (mode !== "accept" && mode !== "refuse" && mode !== "off") throw usage("the mode is accept, refuse or off");
    const off = mode === "off";
    const body = concat(str32(utf8("senders:mode")), str32(off ? NONE : utf8(mode)));
    return built(off ? REMOVE_ACCOUNT_DATASET : SETUP_ACCOUNT_DATASET, NONE, body, { property: "senders:mode", mode });
  }
  const which = v.list, who = v.sender;
  if (which !== "accept" && which !== "refuse") throw usage("the list is accept or refuse");
  const extra: Record<string, unknown> = { list: which };
  let entry: string;
  if (command === "sender-list-remove" && isEntry(who)) entry = who;
  else {
    const account = accountOf(who, chain, "not an address (any format the chain holds), nor a 64-hex entry: " + who);
    const holder = await listHolder(v, sender, chain, client);
    entry = bytesToHex(senderEntry(needGenesis(ctx, ENTRY_NEEDS_CHAIN), holder, account));
    extra.holder = bytesToHex(holder);
  }
  const prop = `senders:${which}:${entry}`;
  extra.entry = entry; extra.property = prop;
  return built(command === "sender-list-add" ? SETUP_ACCOUNT_DATASET : REMOVE_ACCOUNT_DATASET, NONE, concat(str32(utf8(prop)), str32(NONE)), extra);
}

export const BLOCK_KINDS: readonly string[] = ["everything", "funds", "tokens", "messages", "games", "trading", "records", "escrows", "requests", "nodes", "bridge", "governance"];
export const BLOCK_MAX_LINES = 32;
export const SET_BLOCK_LINES = 66;

async function blockLines(command: string, v: Record<string, string>, sender: KeyPair, ctx: SigningContext, chain: string, client: Client | null): Promise<Built> {
  const setting = command === "block-set";
  let holder: Uint8Array | null = null;
  const lines: { op: number; kind: number; code: number; entry: Uint8Array }[] = [];
  const about: Record<string, unknown>[] = [];
  for (const part of v.lines.split(",")) {
    let w = words(part);
    if (w.length === 0) continue;
    let op: number, opName: string;
    if (setting) {
      if (w.length !== 3 || (w[0] !== "block" && w[0] !== "allow")) throw usage('a line is "block|allow <kind|everything> <everybody|me|address>": ' + part);
      op = w[0] === "block" ? 1 : 2; opName = w[0];
      w = w.slice(1);
    } else {
      if (w.length !== 2) throw usage('a removal is "<kind|everything> <everybody|me|address|64-hex entry>": ' + part);
      op = 0; opName = "remove";
    }
    const [kindName, who] = w;
    if (!BLOCK_KINDS.includes(kindName))
      throw usage("the kind is everything, funds, tokens, messages, games, trading, records, escrows, requests, nodes, bridge or governance: " + kindName);
    let code = 2, entry: Uint8Array = NONE, text = "";
    if (who === "everybody") { code = 0; text = "*"; }
    else if (who === "me") { code = 1; text = "me"; }
    else if (!setting && isEntry(who)) entry = hexToBytes(who);
    else {
      const account = accountOf(who, chain, `not everybody, me, an address (any format the chain holds)${setting ? "" : " nor a 64-hex entry"}: ${who}`);
      if (holder === null) holder = await listHolder(v, sender, chain, client);
      entry = senderEntry(needGenesis(ctx, ENTRY_NEEDS_CHAIN), holder, account);
    }
    about.push({ op: opName, kind: kindName, property: `block:${kindName}:${text || bytesToHex(entry)}` });
    lines.push({ op, kind: BLOCK_KINDS.indexOf(kindName), code, entry });
  }
  const refuse = (why: string): ToolError => usage(`SetBlockLines: ${why} (rule block_lines)`);
  if (lines.length < 1 || lines.length > BLOCK_MAX_LINES) throw refuse(`a body carries 1 to ${BLOCK_MAX_LINES} lines, not ${lines.length}`);
  const seen: string[] = [];
  lines.forEach((l, i) => {
    if (l.code === 1 && l.kind === 0) throw refuse(`line ${i}: an account cannot block itself from sending everything`);
    if (l.code === 1 && l.op === 2) throw refuse(`line ${i}: a line about the account's own sending only blocks`);
    const key = `${l.kind}:${l.code}:${bytesToHex(l.entry)}`;
    if (seen.includes(key)) throw refuse(`line ${i}: the body already names this line`);
    seen.push(key);
  });
  const w = new ByteWriter().u8(lines.length);
  for (const l of lines) w.u8(l.op).u8(l.kind).u8(l.code).bytes(l.entry);
  return built(SET_BLOCK_LINES, NONE, w.finish(), { lines: about }, { feeTimes: lines.length });
}

// ---- escrow requests (6) ---------------------------------------------------------------------------

export const DECLINE_REASON_MAX = 512;

/** A bare legacy key is the ZBC account with that key. */
const typedAccount = (who: Uint8Array): Uint8Array => (who.length === 32 ? concat(new Uint8Array(4), who) : who);
const hexOf = (value: unknown): Uint8Array => (typeof value === "string" && isHex(value) ? hexToBytes(value) : NONE);

/** The other side of a decline, read from the node: an open request's row, else the sender of the transaction named. */
async function counterparty(client: Client, targetId: bigint, target: string, me: Uint8Array): Promise<Uint8Array> {
  const ask = target === "escrow"
    ? "name the counterparty as the 5th argument: the address of the escrowed transaction's sender (or '-' to leave it empty: it is then not told)"
    : `name the counterparty as the 5th argument: the requester's address, the account that sent escrow request ${targetId} (its requester_address on ` +
      "/api/v1/escrow_requests?address=<you>), or '-' to leave it empty: it is then not told";
  if (target === "request") {
    const { status, json: j } = await client.getJson("/api/v1/escrow_requests?address=" + bytesToHex(me), true);
    const rows = status === 200 && isObject(j) && Array.isArray(j.escrow_requests) ? j.escrow_requests : [];
    for (const row of rows)
      if (isObject(row) && row.id_str === targetId.toString() && typedAccount(hexOf(row.requester_address)).length === 36) return typedAccount(hexOf(row.requester_address));
  }
  const { status, json: j } = await client.getJson(`/api/v1/transactions/${targetId}`, true);
  if (status === 0) throw usage(`cannot reach the node at ${client.api} to read ${target} ${targetId} (who to tell): ${ask}`);
  if (status !== 200)
    throw usage(`the node lists no open escrow request ${targetId} of yours and answered HTTP ${status} for its transaction (a node keeps a transaction for about a day): ${ask}`);
  if (!isObject(j) || !("sender_account_address" in j) || (target === "request" && j.transaction_type !== 260n))
    throw usage(`transaction ${targetId} on the node is not ${target === "escrow" ? "an escrowed transaction" : "an escrow request"}: ${ask}`);
  const who = typedAccount(hexOf(j.sender_account_address));
  if (who.length !== 36) throw usage(`the node's transaction ${targetId} names no sender: ${ask}`);
  return who;
}

async function refusesEscrow(client: Client, who: Uint8Array): Promise<boolean> {
  const { status, json: j } = await client.getJson("/api/v1/accounts/" + bytesToHex(who), true);
  const policy = status === 200 && isObject(j) ? j.transact_policy : 0n;
  return typeof policy === "bigint" && ((policy >> 5n) & 1n) === 1n;
}

async function decline(v: Record<string, string>, sender: KeyPair, chain: string, client: Client | null): Promise<Built> {
  const targetId = parseInteger(v.target_id, "int64", "target_id");
  const reason = utf8(v.reason ?? ""), target = v.target || "request", who = v.counterparty ?? "";
  if (target !== "request" && target !== "escrow") throw usage("target must be 'request' or 'escrow'");
  if (reason.length > DECLINE_REASON_MAX) throw usage(`reason is longer than ${DECLINE_REASON_MAX} bytes`);
  const body = concat(u64(targetId), str16(reason), target === "escrow" ? Uint8Array.of(1) : NONE);
  let recipient: Uint8Array = NONE, note = "";
  if (who === "-") note = "left empty on purpose: the other side is not told";
  else if (who) recipient = accountOf(who, chain, "invalid counterparty address", "recipient");
  else if (!client) note = "--offline: the other side is not told; name it as the counterparty to tell it";
  else {
    recipient = await counterparty(client, targetId, target, sender.accountBytes);
    if (await refusesEscrow(client, recipient)) {
      note = `left empty: ${bytesToHex(recipient)} refuses escrow transactions (its transact policy, bit 5), and a decline naming it would be refused`;
      recipient = NONE;
    }
  }
  const extra: Record<string, unknown> = { target_id: targetId.toString(), target, recipient: bytesToHex(recipient) };
  if (note) extra.recipient_note = note;
  return built(516, recipient, body, extra);
}

/** What `build` may ask of the machine it runs on: the bytes of a file named on the command line. */
export interface BuildOptions {
  chain?: string;
  client?: Client | null;
  messageBytes?: number;
  escrowGiven?: boolean;
  /** The caller gave a fee: the one a node names is not looked at. */
  feeGiven?: boolean;
  /** The bytes of a file (`--request`); throws when it cannot be read. Without it no file is read. */
  readFile?: (name: string) => Uint8Array;
}

async function fundRequest(v: Record<string, string>, sender: KeyPair, client: Client | null, o: BuildOptions): Promise<Built> {
  const requestId = parseInteger(v.request_id, "int64", "request_id"), me = sender.address;
  if (o.escrowGiven) throw usage("--escrow-* options are not used: the request fixes the escrow terms");
  const route = "/api/v1/escrow_requests?address=" + me;
  let j: Json | undefined;
  if (has(v, "--request")) {   // the node's answer, or one row of it, saved to a file
    const name = v["--request"];
    let content: Uint8Array;
    try {
      if (!o.readFile) throw new Error("no file can be read here");
      content = o.readFile(name);
    } catch { throw usage("--request: cannot read " + name); }
    try { j = readJson(new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(content)); } catch { j = undefined; }
    if (isObject(j) && !("escrow_requests" in j)) j = { escrow_requests: [j] };
    else if (Array.isArray(j)) j = { escrow_requests: j };
    if (!isObject(j) || !Array.isArray(j.escrow_requests)) throw usage(`--request: ${name} holds no escrow request (GET ${route})`);
  } else if (!client) {
    throw usage(`fund-escrow-request --offline: the request's terms come from a node; pass --request <file> holding its answer to GET ${route} (or run it without --offline)`);
  } else {
    const r = await client.getJson(route);
    j = r.json;
    if (r.status !== 200) throw new ToolError(r.status >= 500 ? ExitCode.node_busy : ExitCode.rejected, `the node answered HTTP ${r.status} for the escrow requests`);
    if (!isObject(j) || !Array.isArray(j.escrow_requests)) throw new ToolError(ExitCode.internal, "unexpected escrow_requests answer from the node");
  }
  const rows = (j as { escrow_requests: Json[] }).escrow_requests;
  const row = rows.find((r) => isObject(r) && r.id_str === requestId.toString()) as { [key: string]: Json } | undefined;
  if (!row) throw new ToolError(ExitCode.not_found, `no escrow request ${requestId} names ${me} as the payer`);
  const incomplete = new ToolError(ExitCode.internal, `the node's escrow request ${requestId} is incomplete`);
  if (!ofKinds(row, { status_name: "text", requester_address: "text", approver_address: "text", proposed_amount: "whole", commission: "whole", timeout: "whole", instruction_hex: "text",
                      instruction: "text" })) throw incomplete;
  if (row.status_name !== "pending") throw new ToolError(ExitCode.rejected, `escrow request ${requestId} is ${said(row.status_name)}, not pending`);
  const requester = typedAccount(hexOf(row.requester_address)), approver = hexOf(row.approver_address);
  // whole numbers, at their full width; a member that is not there is 0
  const amount = (row.proposed_amount ?? 0n) as bigint, commission = (row.commission ?? 0n) as bigint, timeout = (row.timeout ?? 0n) as bigint;
  const sealed = (row.instruction_hex ?? "") as string;
  if (requester.length === 0 || approver.length === 0 || amount <= 0n || commission < 0n || timeout < 0n || (sealed !== "" && !isHex(sealed))) throw incomplete;
  let instruction: string;
  try { instruction = sealed ? new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(hexToBytes(sealed)) : ((row.instruction ?? "") as string); } catch {
    throw incomplete;   // no UTF-8: a payload cannot carry it
  }
  const escrow: EscrowTerms = { approver: "", commission, timeout, instruction, approverBytes: approver, escrowRequestId: requestId };
  return built(TransactionType.SendZBC, requester, u64(amount), { escrow_request_id: requestId.toString(), amount, requester: row.requester_address }, { escrow });
}

// ---- an escrow approved by a fact (7) ----------------------------------------------------------------

function escrowFact(v: Record<string, string>, chain: string): Built {
  const refuse = (why: string): ToolError => usage("ApproveEscrowWhen: " + why);
  const escrowHash = hexToBytes(v.escrow_hash), until = parseInteger(v.until_height, "uint32", "until_height");
  const fact = v.fact, a = v.a, b = v.b ?? "", c = v.c ?? "", d = v.d ?? "";
  let code: number, fields: Uint8Array = NONE, height = 0n, least = 0n;
  if (fact === "height") { code = 1; height = whole(a, "height", 0n, (1n << 32n) - 1n); fields = u32(height); }
  else if (fact === "event") code = 2;
  else if (fact === "app") { code = 3; fields = concat(u64(parseInteger(a, "int64", "app_id")), str8(b ? accountOf(b, chain, "invalid winner") : NONE)); }
  else if (fact === "payment") {
    code = 4;
    const token = parseInteger(a, "int64", "token_id");   // of two parts that are wrong the earlier one is named: a before b
    least = whole(b, "b");
    fields = concat(u64(token), u64(least), str8(accountOf(c, chain, "invalid payer")), str8(accountOf(d, chain, "invalid payee")));
  } else if (fact === "escrow") {
    code = 5;
    if (!isHex(a, 64)) throw usage("the other escrow's hash must be 64 hex characters");
    fields = hexToBytes(a);
  } else throw usage("fact must be height, event, app, payment or escrow");
  if (until === 0n) throw refuse("until_height is the last block the trigger waits in, above 0");
  if (fact === "height" && height === 0n) throw refuse("fact 1 names a height above 0");
  if (fact === "event") {
    const eventId = utf8(a), value = utf8(b);
    if (eventId.length < 1 || eventId.length > 128) throw refuse("fact 2: the event id is 1 to 128 bytes");
    if (value.length > 128) throw refuse("fact 2: the value is at most 128 bytes");
    if (!(printable(a) && printable(b))) throw refuse("fact 2: the event id and the value are printable ASCII (0x20-0x7e)");
    fields = concat(str8(eventId), str8(value));
  }
  if (fact === "payment" && least === 0n) throw refuse("fact 4: the payment's least amount is above 0");
  if (fact === "escrow" && bytesToHex(fields) === bytesToHex(escrowHash)) throw refuse("fact 5 names another escrow, not this one");
  const body = concat(escrowHash, u32(until), Uint8Array.of(code), fields);
  return built(68, NONE, body, { escrow_hash: v.escrow_hash, until_height: until, fact, body_hex: bytesToHex(body) });
}

// ---- an outside source (8) -------------------------------------------------------------------------

const LABEL = /^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$/;

/** The host a source's URL names, or "" when the URL is not one the chain takes. */
export function sourceHost(url: string): string {
  if (!url.startsWith("https://")) return "";
  const rest = url.slice(8), slash = rest.indexOf("/");
  const host = slash < 0 ? rest : rest.slice(0, slash), path = slash < 0 ? "" : rest.slice(slash + 1);
  const labels = host.split(".");
  if (host.length > 253 || labels.length < 2 || !labels.every((x) => LABEL.test(x) && !x.includes("\n")) || /^[0-9]+$/.test(labels[labels.length - 1])) return "";
  for (const ch of path) { const o = ch.codePointAt(0)!; if (!(o > 0x20 && o <= 0x7e) || ch === "#" || ch === "\\") return ""; }
  return host;
}

function outsideSource(v: Record<string, string>): Built {
  const refuse = (why: string): ToolError => usage("DeclareSource: " + why);
  const url = v.url, pointer = v.pointer;
  const first = parseInteger(v.first_height, "uint32", "first_height"), interval = parseInteger(v.interval, "uint32", "interval"), rounds = parseInteger(v.rounds, "uint32", "rounds");
  if (rounds > 65535n) throw usage("rounds must be between 1 and 1000");
  const decimals = parseInteger(v.decimals || "0", "uint8", "decimals");
  if (v.form !== "number" && v.form !== "text") throw usage("form must be number or text");
  const urlBytes = utf8(url), pointerBytes = utf8(pointer);
  if (urlBytes.length < 1 || urlBytes.length > 256) throw refuse("the URL is 1 to 256 bytes");
  if (!sourceHost(url))
    throw refuse("the URL is https:// and a host name (lower-case letters, digits, '-', '.'; two labels or more, the last not all digits; no IP address, " +
                 "no port, no user part), then nothing or a path from '/' of printable ASCII without space or '#'");
  if (pointerBytes.length > 128) throw refuse("the JSON pointer is at most 128 bytes");
  if (!printable(pointer) || (pointer && pointer[0] !== "/")) throw refuse("the JSON pointer is empty (the whole document) or begins with '/', in printable ASCII");
  if (rounds < 1n || rounds > 1000n) throw refuse("rounds is 1 to 1000");
  if (first === 0n) throw refuse("the first round's height is above 0");
  if (rounds === 1n && interval !== 0n) throw refuse("one round has interval 0");
  if (rounds > 1n && interval < 4n) throw refuse("the rounds are at least 4 blocks apart");
  if (first + interval * (rounds - 1n) > 0xffffffffn) throw refuse("the last round's height does not fit 4 bytes");
  if (v.form === "number" && decimals > 18n) throw refuse("a number is rounded to 0 to 18 decimals");
  if (v.form === "text" && decimals !== 0n) throw refuse("a text source has decimals 0");
  const body = new ByteWriter().bytes(str16(urlBytes)).bytes(str8(pointerBytes)).u32(Number(first)).u32(Number(interval)).u16(Number(rounds))
    .u8(v.form === "number" ? 0 : 1).u8(Number(decimals)).finish();
  return built(69, NONE, body, { url, pointer, first_height: first, interval, rounds, form: v.form, decimals, body_hex: bytesToHex(body) });
}

// ---- account groups (9) ----------------------------------------------------------------------------

export const GROUP_CONSENT: Record<string, { who: string; tag: string; type: number }> = {
  "link-account": { who: "member", tag: "ZBC-GROUP-LINK", type: 55 }, "transfer-group-control": { who: "new_controller", tag: "ZBC-GROUP-CONTROL", type: 58 },
};

/** What the address that joins a group, or takes its control, signs. */
export function groupConsentDigest(tag: string | Uint8Array, genesisHash: Uint8Array, controller: Uint8Array, second: Uint8Array, validUntilHeight: bigint | number, linkSeq: bigint | number): Uint8Array {
  return sha3_256(concat(typeof tag === "string" ? utf8(tag) : tag, genesisHash, str8(controller), str8(second), u32(validUntilHeight), u32(linkSeq)));
}

function groupConsent(command: string, v: Record<string, string>, sender: KeyPair, ctx: SigningContext): Built {
  const { who, tag, type } = GROUP_CONSENT[command];
  const other = keyPairFromSeed(v[who + "_privkey"]);
  const until = parseInteger(v.valid_until_height, "uint32", "valid_until_height"), seq = parseInteger(v.link_seq || "0", "uint32", "link_seq");
  const genesis = needGenesis(ctx, "a group consent is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
  const signature = sign(groupConsentDigest(tag, genesis, sender.accountBytes, other.accountBytes, until, seq), other.seed);
  const body = concat(Uint8Array.of(1), str8(other.accountBytes), u32(until), u32(seq), Uint8Array.of(0), str16(signature));
  return built(type, NONE, body, { [who]: other.address, valid_until_height: until, link_seq: seq });
}

// ---- the rest --------------------------------------------------------------------------------------

export const POLICY_CATEGORIES: readonly string[] = ["payments", "apps", "tokens", "exchange", "data", "escrow", "node", "bridge", "governance"];

function transactPolicy(v: Record<string, string>): Built {
  let mask = 0;
  const refused: string[] = [];
  for (const part of v.categories.split(",")) {
    const c = stripOf(part, " \t");
    if (c === "" || c === "none" || c === "0") continue;
    if (!POLICY_CATEGORIES.includes(c)) throw usage(`unknown category '${c}' (${POLICY_CATEGORIES.join(",")})`);
    mask |= 1 << POLICY_CATEGORIES.indexOf(c);
    refused.push(c);
  }
  return built(50, NONE, new ByteWriter().u16(mask).finish(), { mask, refused });
}

async function allowanceReply(v: Record<string, string>, client: Client | null, messageBytes: number, feeGiven: boolean): Promise<Built> {
  const offer = parseInteger(v.offer_tx_id, "int64", "offer_tx_id");
  if (!client) throw usage("allowance-reply asks the node for the allowance; it does not run --offline");
  const { status, json: a } = await client.getJson(`/api/v1/allowances/${offer}?message_bytes=${messageBytes}`);
  if (status === 404) throw new ToolError(ExitCode.not_found, "no reply allowance of this offer (never offered, or finished and forgotten)");
  if (status !== 200) throw new ToolError(status >= 500 ? ExitCode.node_busy : ExitCode.rejected, `the node answered HTTP ${status} for the allowance`);
  if (!ofKinds(a, { giver: "text", can_reply: "bool", why_not: "text", left: "whole", replies_left: "whole" }) || hexOf(a.giver).length === 0) throw noAnswer("allowance");
  if (a.can_reply !== true) throw new ToolError(ExitCode.rejected, `the allowance cannot pay a reply now: ${said(a.why_not) || "unknown"}`);
  // a fee the caller gave stands: the node's is not looked at
  return built(71, hexOf(a.giver), u64(offer), { offer_tx_id: offer.toString(), left: a.left ?? 0n, replies_left: a.replies_left ?? 0n },
               { fee: feeGiven ? null : namedFee(a, ["reply_minimum_fee"], "allowance") });
}

/** The labels of `custom` this module builds; a port's list. batch, voucher_create and voucher_claim have their own run (cli.ts). */
export const CUSTOM: readonly string[] = ["send_message", "sender_list", "block_lines", "transact_policy", "decline", "fund_escrow_request", "escrow_fact", "outside_source",
  "group_consent", "allowance_reply"];

/** The parts of one transaction whose description has a `custom` label of CUSTOM. Without a `client` nothing is asked of a node. */
export async function build(def: TxDef, v: Record<string, string>, sender: KeyPair, ctx: SigningContext, o: BuildOptions = {}): Promise<Built> {
  const label = def.custom, command = def.command, chain = o.chain ?? "", client = o.client ?? null, messageBytes = o.messageBytes ?? 0;
  switch (label) {
    case "send_message":
      if (messageBytes === 0) throw usage("send-message carries only its message: give --message <text> (--encrypt seals it to the recipient)");
      return built(0, accountOf(v.recipient, chain, "invalid recipient address: " + shown(v.recipient), "recipient"), NONE);
    case "sender_list": return senderList(command, v, sender, ctx, chain, client);
    case "block_lines": return blockLines(command, v, sender, ctx, chain, client);
    case "transact_policy": return transactPolicy(v);
    case "decline": return decline(v, sender, chain, client);
    case "fund_escrow_request": return fundRequest(v, sender, client, o);
    case "escrow_fact": return escrowFact(v, chain);
    case "outside_source": return outsideSource(v);
    case "group_consent": return groupConsent(command, v, sender, ctx);
    case "allowance_reply": return allowanceReply(v, client, messageBytes, o.feeGiven === true);
    default: throw new Error("no builder for " + command);
  }
}
