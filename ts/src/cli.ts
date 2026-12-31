#!/usr/bin/env node
// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/** zbc-cli: every transaction as a subcommand, the commands that send nothing, and sign-message, verify-message, decrypt-message (spec/cli-contract.md). */
import { randomBytes } from "node:crypto";
import { closeSync, constants, fsyncSync, linkSync, lstatSync, openSync, readFileSync, readSync, unlinkSync, writeSync } from "node:fs";
import { dirname } from "node:path";
import { AnswerTooLong, Client, judgePost, NoChainNamed, nodeUrl, setDefaultTransport, urlMayBeAKey } from "./api.js";
import { encodeZbcAddress, NodeAccountError, parseAccount, ParsedAddress } from "./address.js";
import { BodyContext, buildBody, digitsOnly, parseInteger, shown, validateParam } from "./body.js";
import { BATCH_MAX, BatchAction, batchBody, build, Built, checkValues, checkVoucherAmount, CUSTOM, namedFee, openVouchers, parseVoucherQr, readBatch, SET_BLOCK_LINES, voucherCreateBody,
         voucherQr } from "./commands.js";
import { claimNotice, computeFields, customBody } from "./custom.js";
import { errorClassOf, ExitCode, forgetTyped, noteTyped, ToolError, usage, withoutTypedKeys } from "./errors.js";
import { isSealed, openSealed, seal, SEALED_OVERHEAD } from "./encryption.js";
import { COMMANDS, COMMAND_BY_NAME, HELPERS } from "./generated/commands.js";
import { runHelper } from "./helpers.js";
import { keyPairFromSeed, KeyPair } from "./keys.js";
import { publicKeyOfAddress, signMessage, verifyMessageDetailed } from "./message.js";
import { nodeTransport } from "./node-http.js";
import { checkLayout, checkNodeArgs, DUTY_COMMANDS, isNodeCommand, isNodeKeyText, needsReferenceBlock, nodeArg, nodeKeyPair, PAID_BY_THE_NODE, typedNodeKeys,
         typedNodeLayout } from "./node-key.js";
import { HelperDef, ParamDef, TxDef } from "./spec.js";
import { escrowApprover, escrowBytes, EscrowTerms, SignedTransaction, SigningContext, signingContext, signTransaction, transactionId } from "./transaction.js";
import { ByteWriter, bytesToHex, hexToBytes, isHex, readU32LE, utf8 } from "./util/bytes.js";
import { isObject, Json, lineJson, readJson, stringifyJson } from "./util/json.js";
import { strip } from "./util/text.js";

const DEFAULT_FEE = 5000000n;
const CATEGORY: Record<string, string> = {
  "send-zbc": "value", "liquid-payment": "value", "liquid-payment-stop": "value", "transfer-token": "tokens", "issue-token": "tokens", "mint-token": "tokens",
  "burn-token": "tokens", "finance-token": "tokens", "swap-create": "exchange", "swap-accept": "exchange", "swap-cancel": "exchange", "market-create": "exchange",
  "order-place": "exchange", "order-cancel": "exchange", "app-create": "apps", "app-join": "apps", "app-move": "apps", "app-resign": "apps", "app-claim": "apps",
  "app-settle": "apps", "store-file": "storage", "add-prepaid-storage": "storage", "dfs-create-file": "storage", "register-node": "node", "update-node": "node",
  "remove-node": "node", "claim-node": "node", "governance-vote": "node", "register-gateway": "gateway", "unregister-gateway": "gateway",
  "gateway-heartbeat": "gateway", "archival-register": "gateway", "archival-unregister": "gateway", "register-relay": "gateway", "relay-unregister": "gateway",
  "register-release": "governance", "revoke-release": "governance", "release-authority-propose": "governance", "release-authority-accept": "governance",
  "sign-message": "keys", "verify-message": "keys", "decrypt-message": "keys", "send-zbc-batch": "value", "send-message": "value", "voucher-create": "value",
  "voucher-claim": "value", "voucher-extend": "value", "allowance-offer": "value", "allowance-reply": "value", "transfer-token-batch": "tokens",
  "place-stop-order": "exchange", "dfs-update-file": "storage", "dfs-delete-file": "storage", "fund-stored-file": "storage", "queue-attendance": "node",
  "storage-duty": "node", "registration-proof": "gateway", "link-account": "account", "unlink-account": "account", "transfer-group-control": "account",
  "set-member-permissions": "account", "set-transact-policy": "account", "set-split-policy": "account", "sender-list-mode": "account", "sender-list-add": "account",
  "sender-list-remove": "account", "sender-list-show": "account", "sender-list-check": "account", "sender-list-entry": "account", "block-set": "account",
  "block-remove": "account", "block-show": "account", "block-check": "account", "block-entry": "account",
};
const MESSAGE_COMMANDS: Record<string, { desc: string; params: ParamDef[] }> = {
  "sign-message": { desc: "Sign a message with a private key (ZBC-MSG-v2: bound to one chain, needs --genesis <hex> or a node)", params: [
    { name: "sender_privkey", kind: "privkey", required: true, help: "Sender private key (64 hex)" },
    { name: "message", kind: "string", required: true, help: "text to sign (hex bytes with --hex)" }] },
  "verify-message": { desc: "Verify a message signature against a ZBC_ address (ZBC-MSG-v2 with the chain genesis; v1 accepted until 2026-12-01)", params: [
    { name: "address", kind: "string", required: true, help: "signer's ZBC_ address (or 64-hex public key)" },
    { name: "message", kind: "string", required: true, help: "the signed text (hex bytes with --hex)" },
    { name: "signature", kind: "string", required: true, help: "64-byte Ed25519 signature, 128 hex" }] },
  "decrypt-message": { desc: "Decrypt a transaction message sealed with --encrypt, with the recipient's private key (off-chain)", params: [
    { name: "sender_privkey", kind: "privkey", required: true, help: "the recipient's private key (64 hex); '-' or omitted = ZBC_KEY" },
    { name: "message_hex", kind: "string", required: true, help: "the transaction's message field as hex: ZBE1 then the sealed box" }] },
};

// ZBC_KEY with one positional short and a 64-hex first positional: a typed key with a later argument missing would
// shift into the recipient (or the body) and be published on chain, so the tool refuses (cli-contract.md section 1).
const KEY_GIVEN_TWICE = "ZBC_KEY is set and the first argument looks like a private key: give the key one way";

// Options that belong to single commands: a description lists the ones it takes in `options`, any other command refuses them.
const COMMAND_FLAGS = ["--private"];
const COMMAND_OPTIONS = ["--allow", "--holder", "--request", "--qr-file", "--create-tx-id", "--test", "--node"];
const VOUCHER_ON_THE_COMMAND_LINE = "voucher_qr is a private key: it is never given on the command line, where the process list and the shell history show it; set " +
  "ZBC_VOUCHER (and give @env, or nothing, in its place), pass - to read it from stdin, or give it in --json-input";
// The environment's values this tool reads count as typed (cli-contract.md 4). ZBC_KEY and the other variables that are the place
// FOR a secret are not among them: nothing prints those.
const TYPED_VARIABLES = ["ZBC_API", "ZBC_TIMEOUT", "ZOOBC_GENESIS_HASH"];
const TIMEOUT_MOST = 86400;   // --timeout bounds each wait on the node, and no wait is longer than a day (cli-contract.md 2)
const PROOF_NOT_CHECKED = "the proof's ML-DSA-44 signature was not checked here: check the line with the C++ zbc-cli before sending";
const ruleOff = (name: string): string => `this tool builds the form of rule ${name} in force (the chains of 0.7.2): --rule ${name}=off asks for the form before it, ` +
  "which it does not build; nothing was signed";
const NEW_KEY_NOT_NAMED = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, or unset the variable to change the stake only";

const USAGE_TEXT = `Options:
  -v, --verbose         Verbose output (default is JSON)
  --json-input          Read parameters from JSON on stdin
  --chain <name>        Read the recipient as this chain: zbc, btc, eth, sol, dot, ada, xrp, trx, xtz
  --message <text>      Optional transaction message
  --encrypt             Encrypt --message to the recipient (ZBC only)
  --genesis <hex|v1>    Sign for this chain (its genesis block hash) without asking the node; 'v1' = legacy unbound digest (transactions only: sign-message needs the hash). Default: ask --api.
  --escrow-approver <addr>   Escrow approver address
  --escrow-commission <n>    Escrow commission (atomic units)
  --escrow-timeout <n>       Escrow timeout as a FUTURE Unix timestamp (seconds)
  --escrow-instruction <s>   Escrow instruction
  --fee <n>             Transaction fee (default: 5000000 = 0.05 ZBC, or what the node says a long transaction costs; 0 for a node's typed key)
  --api <url>           API endpoint (default: $ZBC_API, else http://localhost:8080)
  --timeout <s>         Bound for each wait on the node, seconds: to connect, to send, for the next part of
                        its answer, 1 to 86400 (default: $ZBC_TIMEOUT, else 20; also --timeout-seconds). It is no bound for
                        the whole command, which makes several calls: the chain's identity, the price when no
                        --fee is given, the transaction itself. An answer is read up to 4 MiB.
  --hex                 sign-message/verify-message: the message is hex bytes, not text
  --offline             Build, sign and hash, print unsigned_bytes, digest, signature, transaction_bytes and transaction_hash, exit 0 without submitting. Needs --genesis.
  --timestamp <n>       Transaction timestamp, Unix seconds (default: now)

Environment:
  ZBC_KEY               Sender private key (64 hex), used when the key argument is omitted or '-'
  ZBC_NODE_KEY          A node's private key, for a node_privkey given as '@env' (ZBC_NEW_NODE_KEY: new_node_privkey, only as '@env')
  ZBC_REGISTERED_KEY    The gateway's or relay's private key, for a gateway_privkey or relay_privkey given as '@env' or left out
                        ('-' reads any private key but the sender's from standard input, one line each)
  ZBC_API, ZBC_TIMEOUT  Defaults for --api and --timeout
  ZOOBC_GENESIS_HASH    Default for --genesis

Exit codes:
  0 ok  1 internal  2 usage  3 node unreachable  4 insufficient balance  5 fee too low
  6 rejected by node  7 not found  8 timeout  9 node busy (5xx)  10 signature invalid
  JSON errors carry the same code as "exit_code" and its name as "error_class".
`;

// ---- output ----------------------------------------------------------------------------------------
/** Where a run reads and writes: the process's own streams, or what `main` was given in their place. */
export interface Streams { stdin?: string; out?: (text: string) => void; err?: (text: string) => void }
let writeOut = (text: string): void => { process.stdout.write(text); };
let writeErr = (text: string): void => { process.stderr.write(text); };
let givenStdin: string | null = null;
function jsonOut(o: unknown): void { writeOut(stringifyJson(o, 2) + "\n"); }

/** Every error leaves through here, so no sentence that quotes what it refuses need know of typed keys. */
function emitError(e: ToolError, verbose: boolean): number {
  if (verbose) writeErr(`Error: ${withoutTypedKeys(e.message)}\n`);
  else {
    const j = e.toJSON();
    for (const k of ["error", "hint"]) if (typeof j[k] === "string") j[k] = withoutTypedKeys(j[k] as string);
    jsonOut(j);
  }
  return e.code;
}

// ---- standard input ----------------------------------------------------------------------------------
function readByte(buf: Buffer): number {
  for (;;) {
    try { return readSync(0, buf, 0, 1, null); } catch (e) {
      const code = (e as NodeJS.ErrnoException).code;
      if (code === "EAGAIN") { Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 20); continue; }
      if (code === "EOF") return 0;
      throw e;
    }
  }
}
/** One line of standard input, without its end; `hidden`: a terminal does not show what is typed. */
function readLine(prompt: string, hidden: boolean): string {
  if (givenStdin !== null) {
    const end = givenStdin.indexOf("\n");
    const line = end < 0 ? givenStdin : givenStdin.slice(0, end);
    givenStdin = end < 0 ? "" : givenStdin.slice(end + 1);
    return line;
  }
  const tty = process.stdin.isTTY === true;
  const raw = tty && hidden && typeof process.stdin.setRawMode === "function";
  if (raw) process.stdin.setRawMode(true);   // before the prompt: what is typed the moment the prompt stands there is not shown either
  if (tty && prompt) process.stderr.write(prompt);
  const bytes: number[] = [], one = Buffer.alloc(1);
  try {
    for (;;) {
      if (readByte(one) === 0) break;
      const c = one[0];
      if (c === 10 || (raw && c === 13)) break;
      if (raw && c === 3) { process.stdin.setRawMode(false); writeErr("\n"); process.exit(130); }
      if (raw && (c === 127 || c === 8)) { bytes.pop(); continue; }
      bytes.push(c);
    }
  } finally {
    if (raw) { process.stdin.setRawMode(false); writeErr("\n"); }
  }
  try { return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(Uint8Array.from(bytes)); } catch {   // never another text in its place
    throw usage("a line of standard input is not valid UTF-8; it is not repeated here, and nothing was signed");
  }
}
/** All of standard input. `whole` is false when its bytes are no UTF-8: the text then holds U+FFFD in their place, and only what may be a key is looked for in it. */
function readAllStdin(): { text: string; whole: boolean } {
  if (givenStdin !== null) { const text = givenStdin; givenStdin = ""; return { text, whole: true }; }
  let bytes: Uint8Array;
  try { bytes = readFileSync(0); } catch { return { text: "", whole: true }; }
  try { return { text: new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(bytes), whole: true }; } catch {
    return { text: new TextDecoder("utf-8", { ignoreBOM: true }).decode(bytes), whole: false };
  }
}
function readFileBytes(name: string): Uint8Array {
  const b = readFileSync(name);
  return new Uint8Array(b.buffer, b.byteOffset, b.length);
}

// ---- argument parsing -------------------------------------------------------------------------------
const env = (name: string): string => process.env[name] ?? "";
const I63 = 1n << 63n;

interface EscrowGiven { approver?: unknown; commission?: bigint; timeout?: bigint; instruction?: unknown }
interface EscrowChecked { approver: string; commission: bigint; timeout: bigint; instruction: string }
export class Options {
  api = env("ZBC_API") || "http://localhost:8080";
  apiGiven = false;
  feeGiven = false;
  /** null = not given: DEFAULT_FEE, or 0 when a node's own account sends. */
  fee: bigint | null = null;
  timeout = 20;
  genesis = "";
  jsonInput = false; verbose = false; encrypt = false; hex = false; offline = false; help = false;
  message: string | null = null;
  chain = "";
  escrow: EscrowChecked | null = null;
  timestamp: bigint | null = null;
  token: string | null = null;
  /** The parameter `token_id` was given as well, and is not empty. */
  tokenNamed = false;
  /** --rule <name>=on|off, as given. */
  rules = new Map<string, boolean>();
  /** A command's own options (--private, --allow ...): the description names them. */
  opts: Record<string, string> = {};
  constructor() {
    const t = env("ZBC_TIMEOUT");   // anything but 1 to 86400 in digits is not used, without a word
    if (digitsOnly(t) && BigInt(t) > 0n && BigInt(t) <= BigInt(TIMEOUT_MOST)) this.timeout = Number(t);
  }
}

/** Refuse a command option the command does not take, and a rule stated as off (cli-contract.md 9). */
function checkCommandOptions(def: TxDef, o: Options): void {
  for (const name of Object.keys(o.opts)) if (!def.options.includes(name.slice(2))) throw usage(`${name} does not apply to ${def.command}`);
  if (o.message && !def.options.includes("message")) throw usage(`${def.command} carries no message`);
  for (const [name, on] of o.rules) if (!on && (def.rules ?? []).includes(name)) throw usage(ruleOff(name));
}

function checkEscrow(e: EscrowGiven): EscrowChecked {
  if (!e.approver) throw usage("Escrow requires --escrow-approver");
  try { parseAccount(e.approver as string, "", "approver"); } catch (x) {
    if (x instanceof NodeAccountError) throw usage(x.message);
    throw usage(`invalid escrow approver: ${(x as Error).message}`);
  }
  if (!e.timeout || e.timeout <= 0n) throw usage("Escrow requires --escrow-timeout > 0");
  if ((e.commission ?? 0n) < 0n) throw usage("Escrow commission cannot be negative");
  return { approver: e.approver as string, commission: e.commission ?? 0n, timeout: e.timeout, instruction: typeof e.instruction === "string" ? e.instruction : "" };
}

export function parseArgs(argv: string[]): { positional: string[]; o: Options } {
  const o = new Options(), positional: string[] = [], escrow: EscrowGiven = {};
  let escrowGiven = false, i = 0;
  const need = (what = ""): string => { if (i + 1 >= argv.length) throw usage(`${argv[i]} requires a value${what}`); return argv[i + 1]; };
  const integer = (s: string, what: string, name?: string): bigint => {
    if (!digitsOnly(s, true) || BigInt(s) < -I63 || BigInt(s) >= I63) throw usage(what);
    if (s.startsWith("-")) throw usage(`${name ?? argv[i]} must not be negative, got: ${s}`);   // no number is negative (cli-contract.md 1)
    return BigInt(s);
  };
  for (; i < argv.length; i++) {
    const a = argv[i];
    if (a === "-v" || a === "--verbose") o.verbose = true;
    else if (a === "--json") o.verbose = false;
    else if (a === "--json-input") o.jsonInput = true;
    else if (a === "--encrypt") o.encrypt = true;
    else if (a === "--hex") o.hex = true;
    else if (a === "--offline") o.offline = true;
    else if (a === "-h" || a === "--help") o.help = true;
    else if (a === "--message") { o.message = need(); i++; }
    else if (a === "--fee") { o.fee = integer(need(), "--fee must be a whole number of atomic units"); i++; }
    else if (a === "--api") { o.api = need(); o.apiGiven = true; i++; }
    else if (a === "--timeout" || a === "--timeout-seconds") {
      const v = need(" (seconds)"); i++;
      if (!digitsOnly(v)) throw usage(`${a} must be a whole number of seconds`);
      const t = BigInt(v);
      if (t > BigInt(TIMEOUT_MOST)) throw usage(`${a} (seconds) is out of range (at most ${TIMEOUT_MOST}), got: ${v}`);
      if (t <= 0n) throw usage(`${a} must be > 0`);
      o.timeout = Number(t);
    } else if (a === "--genesis") { o.genesis = need(); i++; }
    else if (a === "--chain") { o.chain = need(); i++; }
    else if (a === "--token") { o.token = need(); i++; }
    else if (a === "--rule") {
      const text = need(" (<name>=on|off)"); i++;
      const eq = text.indexOf("="), name = eq < 0 ? text : text.slice(0, eq), state = eq < 0 ? "" : text.slice(eq + 1);
      if (!name || (state !== "on" && state !== "off")) throw usage("--rule takes <name>=on or <name>=off");
      if (o.rules.has(name)) throw usage(`--rule ${name} is given twice`);
      o.rules.set(name, state === "on");
    } else if (COMMAND_FLAGS.includes(a)) o.opts[a] = "";
    else if (COMMAND_OPTIONS.includes(a)) { o.opts[a] = need(); i++; }
    else if (a === "--timestamp") {
      const v = need(" (Unix seconds)"); i++;
      o.timestamp = integer(v, "--timestamp must be a whole number of Unix seconds", "--timestamp (Unix seconds)");
      if (o.timestamp <= 0n) throw usage("--timestamp must be > 0");
    } else if (a === "--escrow-approver") { escrow.approver = need(); escrowGiven = true; i++; }
    else if (a === "--escrow-commission") { escrow.commission = integer(need(), "--escrow-commission must be a whole number of atomic units"); escrowGiven = true; i++; }
    else if (a === "--escrow-timeout") {
      escrow.timeout = integer(need(), "--escrow-timeout must be a Unix timestamp in seconds", "--escrow-timeout (a Unix timestamp in seconds)"); escrowGiven = true; i++;
    } else if (a === "--escrow-instruction") { escrow.instruction = need(); escrowGiven = true; i++; }
    else if (a.length > 1 && a[0] === "-" && !(/^\p{Nd}/u.test(a.slice(1)) || a[1] === ".")) throw usage("Unknown option: " + a);
    else positional.push(a);
  }
  if (o.offline && !o.genesis && !env("ZOOBC_GENESIS_HASH")) throw usage("--offline needs --genesis <hex|v1> (or ZOOBC_GENESIS_HASH): nothing is asked of a node");
  if (escrowGiven) o.escrow = checkEscrow(escrow);
  return { positional, o };
}

/**
 * A whole number of --json-input: a JSON integer, or a text of digits only. Never negative (cli-contract.md 7); no sign, no
 * space, no fraction, no exponent, and no true or null read as a number.
 */
function wholeOf(value: Json, field: string): bigint {
  let s: string;
  if (typeof value === "bigint") s = value.toString();
  else if (typeof value === "string") s = value;
  else throw usage(`${field} must be a whole number (a JSON integer or a text of digits), got: ${kindOf(value)}`);
  if (s.startsWith("-") && digitsOnly(s.slice(1))) throw usage(`${field} must not be negative, got: ${s}`);
  if (!digitsOnly(s) || BigInt(s) >= I63) throw usage(`${field} must be a whole number (a JSON integer or a text of digits), got: ${shown(s)}`);
  return BigInt(s);
}

/** How a refusal names a value of the JSON that is of the wrong kind: never the text itself. */
const kindOf = (x: Json): string => (isObject(x) ? "an object" : Array.isArray(x) ? "a list" : typeof x === "string" ? "a text" : lineJson(x));
const U64 = 1n << 64n;
const ESCROW_PARTS = ["approver", "commission", "timeout", "instruction"];

/**
 * Every member of the object of --json-input is read or refused, never passed over (cli-contract.md 1): a payment whose
 * "escrow" is a text must not go out without its escrow, nor what says "offline": "true" to a node. The kinds are those of the
 * JSON as it was read, where a whole number keeps every digit: a parameter is a text or a whole number of 64 bits, and true is
 * no number.
 */
function checkJson(j: { [key: string]: Json }, params: ParamDef[]): void {
  const fault = (name: string, what: string, x: Json): ToolError => usage(`${name} must be ${what}, got: ${kindOf(x)}`);
  const names = params.map((p) => p.name);
  for (const name of Object.keys(j)) {
    const x = j[name];
    if (names.includes(name)) {
      if (typeof x !== "string" && !(typeof x === "bigint" && x >= -I63 && x < U64)) throw fault(name, "a whole number or a text (in quotes)", x);
    } else if (name === "offline" || name === "hex" || name === "verbose") {
      if (typeof x !== "boolean") throw fault(name, "true or false", x);
    } else if (name === "api_url" || name === "message") {
      if (typeof x !== "string") throw fault(name, "a text (in quotes)", x);
    } else if (name === "escrow") {
      if (!isObject(x)) throw fault(name, "an object with approver, commission, timeout and instruction", x);
      for (const part of Object.keys(x)) {
        if (!ESCROW_PARTS.includes(part)) throw usage("unknown field in the JSON: escrow." + part);
        if ((part === "approver" || part === "instruction") && typeof x[part] !== "string") throw fault("escrow." + part, "a text (in quotes)", x[part]);
      }
    } else if (name !== "fee" && name !== "timeout_seconds" && name !== "timestamp")
      throw usage(`unknown field in the JSON: ${name} (an option such as --encrypt, --chain or --genesis is typed on the command line)`);
  }
}

/** What the JSON says counts as typed, not only how it is written: "\u0063" in the middle of a key is the character c. */
function noteSaid(x: Json): void {
  if (typeof x === "string") noteTyped(x);
  else if (Array.isArray(x)) x.forEach(noteSaid);
  else if (isObject(x)) for (const name of Object.keys(x)) { noteTyped(name); noteSaid(x[name]); }
}

/**
 * An empty text in the place of a parameter that has a default is the default (cli-contract.md 1). One with `min_bytes` is
 * never read so: a multisig's empty nonce would be the nonce 0, another account's.
 */
const orDefault = (p: ParamDef, value: string): string => (value === "" && p.default && p.min_bytes === undefined ? p.default : value);

const isPlaceholder = (s: string): boolean => s === "-" || s === "@env" || s === "env:ZBC_KEY";

/**
 * The private keys besides the sender's: '-' is one line of standard input, '@env' or nothing the variable the description
 * names (cli-contract.md 1), but for update-node's new key, which has to be named. So no key has to stand on the command
 * line, where every user of the machine can read it.
 */
export function readSecrets(params: ParamDef[], values: Record<string, string>): void {
  for (const p of params) {
    if (p.name === "sender_privkey" || (p.kind !== "privkey" && !p.env)) continue;
    const name = p.name, variable = p.env;
    let v = values[name] ?? "";
    if (v === "-") {
      v = strip(readLine(`${p.help}: `, true));
      if (!v) throw usage(`${name} is '-' but nothing was read from standard input`);
    } else if (v === "@env") {
      v = variable ? env(variable) : "";
      if (!v) throw usage(`${name} is @env but ${variable ? variable + " is not set" : "no variable holds it: pass - and give it on standard input"}`);
    } else if (v === "" && name === "new_node_privkey") {   // a variable left in the environment must not make a stake update a key change
      if (variable && env(variable)) throw usage(NEW_KEY_NOT_NAMED);
    } else if (v === "" && variable) {
      v = env(variable);
      if (!v && p.required) throw usage(`${name} is required: set ${variable}, pass - to give it on standard input, or use --json-input`);
    }
    values[name] = v;
  }
}

function resolveParams(params: ParamDef[], positional: string[], o: Options): Record<string, string> {
  const values: Record<string, string> = {};
  const keyIsFirst = params.length > 0 && params[0].name === "sender_privkey";
  const envKey = keyIsFirst ? env("ZBC_KEY") : "";
  const offlineNeedsGenesis = (): void => {
    if (o.offline && !o.genesis && !env("ZOOBC_GENESIS_HASH")) throw usage("--offline needs --genesis <hex|v1> (or ZOOBC_GENESIS_HASH): nothing is asked of a node");
  };
  if (o.jsonInput) {
    const input = readAllStdin(), text = strip(input.text);
    noteTyped(text);
    if (!text) throw usage("No JSON input received on stdin");
    if (!input.whole) throw usage("Invalid JSON input");
    let parsed: Json;
    try { parsed = readJson(text); } catch { throw usage("Invalid JSON input"); }
    if (!isObject(parsed)) throw usage("Invalid JSON input");
    const j = parsed;
    noteSaid(j);   // before the first refusal
    checkJson(j, params);
    const given = (name: string): boolean => Object.prototype.hasOwnProperty.call(j, name);
    for (const p of params) {
      if (given(p.name)) {
        const v = j[p.name];
        values[p.name] = orDefault(p, typeof v === "string" ? v : lineJson(v));
        if (p.name === "token_id" && v !== "") o.tokenNamed = true;
      }
      else if (p.default) values[p.name] = p.default;
      else if (p.name === "sender_privkey" && envKey) values[p.name] = envKey;
      else if (p.required && !(p.env && env(p.env))) throw usage("Missing required field: " + p.name);
      else values[p.name] = "";
      if (keyIsFirst && p.name === "sender_privkey" && isPlaceholder(values[p.name])) {
        if (!envKey) throw usage("sender_privkey is '-' but ZBC_KEY is not set");
        values[p.name] = envKey;
      }
    }
    const num = (k: string): bigint | null => (given(k) ? wholeOf(j[k], k) : null);
    const fee = num("fee");
    if (fee !== null) o.fee = fee;
    const to = num("timeout_seconds");
    if (to !== null) {
      if (to <= 0n || to > BigInt(TIMEOUT_MOST)) throw usage(`timeout_seconds must be 1 .. ${TIMEOUT_MOST}`);
      o.timeout = Number(to);
    }
    const ts = num("timestamp");
    if (ts !== null) {
      if (ts <= 0n) throw usage("timestamp must be > 0");
      o.timestamp = ts;
    }
    // checkJson saw the kinds. A --offline, --hex or --verbose that was typed is never taken back.
    if (given("offline") && j.offline === true) o.offline = true;
    if (given("hex") && j.hex === true) o.hex = true;
    if (given("verbose") && j.verbose === true) o.verbose = true;
    if (given("api_url")) o.api = j.api_url as string;
    // a parameter of the same name is that parameter: sign-message's message
    if (given("message") && !params.some((p) => p.name === "message")) o.message = j.message as string;
    if (given("escrow")) {   // without an approver, {} too, it is what --escrow-timeout without --escrow-approver is
      const said = j.escrow as { [key: string]: Json }, e: EscrowGiven = {};
      const has = (k: string): boolean => Object.prototype.hasOwnProperty.call(said, k);
      if (has("commission")) e.commission = wholeOf(said.commission, "escrow.commission");
      if (has("timeout")) e.timeout = wholeOf(said.timeout, "escrow.timeout");
      if (has("approver")) e.approver = said.approver;
      if (has("instruction")) e.instruction = said.instruction;
      o.escrow = checkEscrow(e);
    }
    offlineNeedsGenesis();
    readSecrets(params, values);
    return values;
  }
  if (positional.length === 0 && process.stdin.isTTY && o.verbose) {
    for (const p of params) {
      // a voucher's QR text is the voucher's key: it is not shown either
      const answer = strip(readLine(`  ${p.help}${p.default ? ` [${p.default}]` : ""}: `, p.kind === "privkey" || p.kind === "voucher"));
      values[p.name] = answer || p.default || "";
      if (p.name === "sender_privkey" && (!values[p.name] || isPlaceholder(values[p.name]))) values[p.name] = envKey;
      if (p.required && !values[p.name]) throw usage("Missing required argument: " + p.name);
    }
    return values;
  }
  const pos = positional.slice();
  if (keyIsFirst) {
    const required = params.filter((p) => p.required && !p.default).length;
    if (pos.length > 0 && isPlaceholder(pos[0])) {
      if (!envKey) throw usage("key argument is '-' but ZBC_KEY is not set");
      pos[0] = envKey;
    } else if (envKey && pos.length + 1 === required) {
      if (pos.length > 0 && (isHex(pos[0], 64) || isNodeKeyText(pos[0]))) throw usage(KEY_GIVEN_TWICE);
      pos.unshift(envKey);
    }
  }
  params.forEach((p, i) => {
    if (i < pos.length) {
      values[p.name] = orDefault(p, pos[i]);
      if (p.name === "token_id" && pos[i] !== "") o.tokenNamed = true;
      if (p.kind === "voucher" && !["", "-", "@env"].includes(pos[i])) throw usage(VOUCHER_ON_THE_COMMAND_LINE);
    } else if (p.default) values[p.name] = p.default;
    else if (p.required) throw usage("Missing required argument: " + p.name + (i === 0 && keyIsFirst ? " (pass it, or set ZBC_KEY)" : ""));
    else values[p.name] = "";
  });
  const extra = pos.slice(params.length);
  if (extra.length > 2) throw usage(`Unexpected extra argument ${shown(extra[2])}: this command takes ${params.length} arguments, then optionally [fee] [api_url]`);
  if (extra.length > 0 && o.fee !== null)
    throw usage(`The fee is given twice (--fee and the positional ${shown(extra[0])}); give it once. If that value was meant as another field, this command does not take it.`);
  if (extra.length > 1 && o.apiGiven) throw usage(`The node URL is given twice (--api and the positional ${shown(extra[1])}); give it once.`);
  if (extra.length > 0) {
    if (!digitsOnly(extra[0]) || BigInt(extra[0]) >= I63)   // a negative one too
      throw usage(`Fee must be a whole number of atomic units, got ${shown(extra[0])}. The API endpoint is passed with --api URL, not as a positional argument.`);
    o.fee = BigInt(extra[0]);
  }
  if (extra.length > 1) o.api = extra[1];
  readSecrets(params, values);
  return values;
}

// ---- help --------------------------------------------------------------------------------------------
function commandOf(cmd: string): { desc: string; params: ParamDef[]; type: number } | null {
  if (Object.prototype.hasOwnProperty.call(MESSAGE_COMMANDS, cmd)) return { ...MESSAGE_COMMANDS[cmd], type: 0 };
  const h = HELPERS.get(cmd);
  if (h) return { desc: h.description, params: h.params, type: 0 };
  const d = COMMAND_BY_NAME.get(cmd);
  return d ? { desc: d.description, params: d.params, type: d.type } : null;
}

function printList(): void {
  const entries: [string, string][] = [...COMMANDS.map((c): [string, string] => [c.command, c.description]),
    ...Object.entries(MESSAGE_COMMANDS).map(([k, v]): [string, string] => [k, v.desc]), ...[...HELPERS.values()].map((h): [string, string] => [h.command, h.description])];
  entries.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));
  const groups = new Map<string, string[]>();
  for (const [cmd, desc] of entries) {
    const g = CATEGORY[cmd] ?? "other";
    if (!groups.has(g)) groups.set(g, []);
    groups.get(g)!.push(`  ${cmd.padEnd(26)}${desc}`);
  }
  const out = [`ZooBC unified transaction CLI — ${entries.length} commands.`, "  Default: JSON in, JSON out.   --verbose: prompt each field + text output.",
    "  echo '{...}' | zbc-cli <cmd> --json-input     zbc-cli help <cmd>  (fields for one tx)", ""];
  for (const g of ["value", "tokens", "exchange", "apps", "storage", "account", "node", "gateway", "governance", "keys", "other"])
    if (groups.has(g)) out.push(`[${g}]`, ...groups.get(g)!, "");
  out.push("First param is the sender private key (or set ZBC_KEY and omit it / pass '-'); verify-message takes an address.",
    "`zbc-cli help <cmd>` shows a command's JSON fields; `zbc-cli <cmd> --help` the options, env vars and exit codes.");
  writeOut(out.join("\n") + "\n");
}

function printHelp(cmd: string): number {
  const c = commandOf(cmd);
  if (!c) { writeErr(`Unknown command: ${withoutTypedKeys(cmd)} (try \`zbc-cli list\`)\n`); return ExitCode.usage; }
  const lines = [`${cmd} — ${c.desc}  (tx type ${c.type})`, "JSON fields (default: JSON in/out; --json-input reads them on stdin; positional order matches):"];
  const sample: Record<string, string> = {};
  for (const p of c.params) {
    lines.push(`  ${p.name.padEnd(18)}${p.required ? "(required) " : "(optional) "}${p.help}${p.default ? `  [default: ${p.default}]` : ""}`);
    sample[p.name] = p.default || "...";
  }
  lines.push("Sample: " + lineJson(sample), "Run with --verbose to be prompted for each field and get human-readable output.");
  writeOut(lines.join("\n") + "\n");
  return 0;
}

function printUsage(cmd: string, params: ParamDef[]): void {
  const args = params.map((p) => (p.required ? ` <${p.name}>` : ` [${p.name}]`)).join("");
  writeOut(`zbc-cli ${cmd}\n\nUsage:\n  zbc-cli ${cmd} [options]${args} [fee] [api_url]\n\n${USAGE_TEXT}\nParameters:\n${params.map((p) => `  ${p.name.padEnd(22)}${p.help}`).join("\n")}\n`);
}

// ---- messages ----------------------------------------------------------------------------------------
function messageBytes(text: string, hex: boolean): Uint8Array {
  if (!hex) return utf8(text);
  if (!isHex(text)) throw usage("--hex message is not valid hex");
  return hexToBytes(text);
}

// ZBC-MSG-v2 binds the signature to one chain (spec/signing.md 5a): the genesis comes from a node or --genesis, as for transactions.
async function runSignMessage(v: Record<string, string>, o: Options): Promise<number> {
  if (!isHex(v.sender_privkey, 64)) throw usage("Private key must be 64 hex characters (32 bytes)");
  const msg = messageBytes(v.message, o.hex);
  const ctx = await signingContextOf(o, new Client(o.api, o.timeout));
  if (ctx.version !== 2) throw usage("ZBC-MSG-v2 binds the signature to one chain: it needs the chain's genesis (a node, or --genesis <hex>)");
  const s = signMessage(v.sender_privkey, msg, ctx.genesisHash);
  if (o.verbose) writeOut(`Address:   ${s.address}\nDigest:    ${s.digest}\nSignature: ${s.signature}\n`);
  else jsonOut({ success: true, ...s, ...(o.hex ? {} : { message: v.message }) });
  return 0;
}

// v2 first (needs the chain genesis: a node, or --genesis <hex>); v1 only until its sunset.
async function runVerifyMessage(v: Record<string, string>, o: Options): Promise<number> {
  const pub = publicKeyOfAddress(v.address);
  if (!pub) throw usage("address must be a ZBC_ account (Ed25519) address");
  const msg = messageBytes(v.message, o.hex);
  if (!isHex(v.signature)) throw usage("signature must be hex");
  if (v.signature.length !== 128) throw usage("signature must be 64 bytes (128 hex characters)");
  let genesis: Uint8Array | undefined;
  try {
    const ctx = await signingContextOf(o, new Client(o.api, o.timeout));
    if (ctx.version === 2) genesis = ctx.genesisHash;
  } catch (e) { if (!(e instanceof ToolError)) throw e; }   // no genesis known: only the v1 fallback can verify
  const r = verifyMessageDetailed(v.address, msg, v.signature, genesis);
  const address = encodeZbcAddress(pub);
  const code = r.valid ? ExitCode.ok : ExitCode.verify_failed;
  if (o.verbose) writeOut(`${r.valid ? "VALID" : "INVALID"} signature for ${address}\n`);
  else jsonOut({ success: true, valid: r.valid, scheme: r.scheme, address, digest: bytesToHex(r.digest), exit_code: code, error_class: r.valid ? "ok" : "verify_failed" });
  return code;
}

function runDecryptMessage(v: Record<string, string>, o: Options): number {
  if (!isHex(v.sender_privkey, 64)) throw usage("Private key must be 64 hex characters (32 bytes)");
  if (!isHex(v.message_hex)) throw usage("message_hex must be hex");
  const field = hexToBytes(v.message_hex);
  if (!isSealed(field)) throw usage("message is not encrypted (no ZBE1 prefix)");
  const plaintext = openSealed(field, hexToBytes(v.sender_privkey));
  if (plaintext === null) throw new ToolError(ExitCode.verify_failed, "decryption failed: the key does not open this message, or it is corrupted");
  const text = new TextDecoder("utf-8", { ignoreBOM: true }).decode(plaintext);
  if (o.verbose) writeOut(text + "\n");
  else jsonOut({ success: true, recipient: keyPairFromSeed(v.sender_privkey).address, message: text, message_hex: bytesToHex(plaintext) });
  return 0;
}

// ---- transactions ----------------------------------------------------------------------------------
async function signingContextOf(o: Options, client: Client): Promise<SigningContext> {
  const g = o.genesis || env("ZOOBC_GENESIS_HASH");
  if (g) {
    try { return signingContext(g); } catch (e) { throw usage((e as Error).message); }
  }
  try { return await client.signingRule(); } catch (e) {
    if (e instanceof NoChainNamed || e instanceof AnswerTooLong) throw e;   // it answered, and is no node of a chain: the words are its own
    // no answer; an answer's status is named in its own words
    if (e instanceof ToolError && (e.code === ExitCode.node_unreachable || e.code === ExitCode.timeout) && !("http_code" in e.extra))
      throw new ToolError(e.code, `${e.code === ExitCode.timeout ? "timed out reading" : "cannot read"} /api/v1/node/info from ${o.api} to learn which chain to sign for; pass --genesis <hex> to sign for a known chain`);
    throw e;
  }
}

/**
 * Refuse what is wrong for the kind of node keys the chain has; a command that signs for a node asks, unless --genesis or
 * --offline says not to. ZOOBC_GENESIS_HASH alone names the chain to sign for and does not stop the question (node-keys.md 7).
 */
async function checkChain(def: TxDef, v: Record<string, string>, o: Options, client: Client, ctx: SigningContext): Promise<void> {
  if (o.genesis || o.offline || !isNodeCommand(def.command)) return;
  let known = ctx.typedNodeKeys ?? null;
  if (env("ZOOBC_GENESIS_HASH")) {   // the chain to sign for came from the environment: node/info was not read yet
    const info = await client.nodeInfo();
    known = typedNodeKeys(isObject(info) ? info : {});
  }
  const typed = known !== null ? known : typedNodeKeys({}, await client.feeParams());
  if (typed === null)
    throw new ToolError(ExitCode.node_unreachable, `cannot read /api/v1/blockchain/fee-params from ${o.api} to learn how this chain names a node's key; pass --genesis <hex> to sign for a known chain`);
  checkLayout(def, v, typed);
}

const isNodePair = (k: KeyPair): boolean => "nodeKey" in k;

/** The signing key pair; a typed node key makes it the node's own account, which pays no fee and takes no escrow. */
function senderOf(def: TxDef, v: Record<string, string>, o: Options): KeyPair {
  const text = v[def.sender_key];
  o.feeGiven = o.fee !== null;
  if (!DUTY_COMMANDS.includes(def.command) || !isNodeKeyText(text)) {
    if (o.fee === null) o.fee = DEFAULT_FEE;
    return keyPairFromSeed(text);
  }
  let sender: KeyPair;
  try { sender = nodeKeyPair(text); } catch (e) { throw usage(`${def.sender_key}: ${(e as Error).message}`); }
  if (o.escrow) throw usage("a node's own account cannot send an escrow");
  if (PAID_BY_THE_NODE.includes(def.command)) {
    if (o.fee === null) o.fee = DEFAULT_FEE;
    return sender;
  }
  if (o.fee) throw usage("a node's own account pays nothing: leave the fee out (0)");
  o.fee = 0n;
  return sender;
}

// The question what a transaction costs (api.md 3c).
const FEE_DOUBT_BYTES = 256;        // body, message and escrow part above this may well cost more than the default fee
const FEE_CEILING = 500000000n;     // 5 ZBC: the most that is paid because a node says so
const SEND_ZBC = 1, ATTEST_EVENT = 17, SCHEDULED_TRANSFER = 29;
const TRANSACTION_EXPIRATION_SECONDS = 3600n;   // a block can carry a transaction for an hour after its timestamp

/**
 * The default fee, raised to what the node says the transaction costs at least (api.md 3c). A fee the caller gave, and a
 * duty's 0, are never changed. Without an answer the default stays, and standard error says so where it may well be too
 * little: a long transaction, a schedule of several fires, a node's own that pays. ToolError above the ceiling, before
 * anything is signed.
 */
export async function feeOfSize(type: number, o: Options, client: Client | null, sender: KeyPair, body: Uint8Array, message: Uint8Array, timestamp: bigint, escrow: EscrowTerms | null,
                         fee: bigint, actions: number): Promise<bigint> {
  if (o.feeGiven || fee <= 0n) return fee;
  const ofNode = isNodePair(sender);
  const fires = type === SCHEDULED_TRANSFER && body.length >= 28 ? readU32LE(body, 24) : 0;   // after three 8-byte fields
  const size = body.length + message.length + (escrow ? escrowBytes(escrow).length : 0);
  const doubtful = size > FEE_DOUBT_BYTES || fires > 1 || ofNode;
  const query: Record<string, string | number | bigint> = { type, body_length: body.length, message_length: message.length };
  if (type === ATTEST_EVENT || ofNode) query.sender = bytesToHex(sender.accountBytes);   // who sends decides whether it pays
  if (fires) query.fires = fires;   // the node prices a schedule once per fire
  if (type === SET_BLOCK_LINES) query.body = bytesToHex(body);   // its price is that of its lines
  if (actions) query.actions = actions;
  if (escrow) {
    const lock = BigInt(escrow.timeout) - timestamp;
    Object.assign(query, { escrow: 1, escrow_instruction_length: utf8(escrow.instruction ?? "").length, escrow_lock_seconds: lock > 0n ? lock : 0n,
                           escrow_approver_length: escrowApprover(escrow).length, escrow_kind: BigInt(escrow.escrowRequestId ?? 0) !== 0n ? "request" : "single" });
  }
  const asked = o.offline || !client ? null : await client.estimateFee(query);
  if (asked === null) {
    if (doubtful)
      writeErr(`fee: ${o.offline ? "no node is asked (--offline)" : "the node did not name one"}, so the default of ${fee} atomic units is assumed; this transaction can cost more: give --fee <n>\n`);
    return fee;
  }
  if (asked <= fee) return fee;
  if (asked > FEE_CEILING)
    throw usage(`the node at ${o.api} names a fee of ${asked} atomic units for this transaction of ${size} bytes, above the 5 ZBC this tool pays without being told: ` +
                "ask another node, or give --fee if it is meant; nothing was signed");
  writeErr(`fee: ${asked} atomic units, the minimum the node names for this transaction (the default, ${fee}, is below it)\n`);
  return asked;
}

const INNER_FEE = 10000000n;   // 0.1 ZBC: the least a multisig's inner payment is signed with when its fee is left empty

/**
 * The fee of the SendZBC inside a multisig when none was typed (api.md 3c): the node's price for it, at least INNER_FEE.
 * Every participant signs it, so nobody can raise it afterwards: too little where the voted fee scale is high, and the inner
 * payment stays pending for ever. --offline, or no answer: INNER_FEE, and standard error says that it is assumed. ToolError
 * above the ceiling, before anything is signed.
 */
async function innerFee(o: Options, client: Client): Promise<bigint> {
  const query = `type=${SEND_ZBC}&body_length=8&message_length=0`;   // the outer escrow is not its
  const asked = o.offline ? null : await client.estimateFee({ type: SEND_ZBC, body_length: 8, message_length: 0 });
  if (asked === null) {
    writeErr(`inner fee: none was given and ${o.offline ? "no node is asked (--offline)" : `the node at ${withoutTypedKeys(o.api)} did not name one`}, so ${INNER_FEE} atomic units (0.1 ZBC) is assumed. ` +
                         `This inner transaction can cost more: ask a node GET /api/v1/blockchain/estimate-fee?${query} and give it as inner_fee.\n`);
    return INNER_FEE;
  }
  if (asked <= INNER_FEE) return INNER_FEE;
  if (asked > FEE_CEILING)
    throw usage(`the node at ${o.api} names a fee of ${asked} atomic units for this transaction of 8 bytes, above the 5 ZBC this tool pays without being told: ` +
                "ask another node, or give the inner fee if it is meant; nothing was signed");
  writeErr(`the inner fee: ${asked} atomic units, the minimum the node names for this transaction (the default, ${INNER_FEE}, is below it)\n`);
  return asked;
}

/** The --escrow-* options as the envelope's escrow block, for whatever command they were given. */
function escrowOf(o: Options): EscrowTerms | null {
  return o.escrow ? { approver: o.escrow.approver, commission: o.escrow.commission, timeout: o.escrow.timeout, instruction: o.escrow.instruction } : null;
}

/** The bytes of --message; with --encrypt sealed to the recipient's key (signing.md 8). */
function messageOf(o: Options, recipient: Uint8Array): Uint8Array {
  let message = utf8(o.message ?? "");
  if (o.encrypt && message.length) {
    if (recipient.length !== 36 || recipient[0] || recipient[1] || recipient[2] || recipient[3]) throw usage("--encrypt is only supported for ZBC recipients");
    message = seal(message, recipient.slice(4));
  }
  return message;
}

type Out = Record<string, unknown>;
type Held = (outcome: string, signed: SignedTransaction) => Out;
interface Parts { type: number; recipient: Uint8Array; body: Uint8Array; escrow: EscrowTerms | null }

/**
 * Sign one transaction and, unless --offline, send it: the exit code and the answer. `held` is told the outcome and the hash
 * first (offline, accepted, refused, not_sent, unknown) and may add fields to the answer. `ownFee`: the fee is the chain's own
 * figure for this command (a voucher's, an allowance's) and no price by size replaces it.
 */
async function send(o: Options, client: Client, ctx: SigningContext, sender: KeyPair, built: Parts, timestamp: bigint, common: Out, fee: bigint,
                    more: { actions?: number; held?: Held; ownFee?: boolean } = {}): Promise<{ code: number; out: Out }> {
  const message = messageOf(o, built.recipient);
  let signed: SignedTransaction;
  try {
    if (!more.ownFee) fee = await feeOfSize(built.type, o, client, sender, built.body, message, timestamp, built.escrow, fee, more.actions ?? 0);
    signed = signTransaction({ type: built.type, timestamp, sender: sender.accountBytes, recipient: built.recipient, fee, body: built.body, escrow: built.escrow, message }, sender, ctx);
  } catch (e) {
    if (e instanceof ToolError) throw e;
    if (e instanceof NodeAccountError) throw usage(e.message);   // a node's account that came from a node's answer or a file
    throw usage(`Invalid escrow approver: ${(e as Error).message}`);
  }
  const hash = bytesToHex(signed.hash), bytes = bytesToHex(signed.bytes);
  const fields: Out = { transaction_hash: hash, transaction_type: built.type, sender_account_address: signed.payload.sender_account_address,
                        recipient_account_address: signed.payload.recipient_account_address, fee, timestamp };
  const extra: Out = {};
  if (o.message) extra.message = o.message;
  if (signed.payload.escrow) extra.escrow = signed.payload.escrow;
  Object.assign(extra, common);
  const tell = (outcome: string): Out => (more.held ? more.held(outcome, signed) : {});
  if (o.offline) {
    const out: Out = { success: true, offline: true, ...fields, signing_version: signed.signingVersion };
    if (signed.genesisHash) out.genesis_hash = bytesToHex(signed.genesisHash);
    Object.assign(out, { unsigned_bytes: bytesToHex(signed.unsigned), digest: bytesToHex(signed.digest), signature: bytesToHex(signed.signature), transaction_bytes: bytes,
                         payload: signed.payload }, extra, tell("offline"));
    return { code: 0, out };
  }
  let status: number, answer: Json;
  try { ({ status, body: answer } = await client.submit(signed.payload)); } catch (e) {
    if (!(e instanceof ToolError)) throw e;
    const outcome = typeof e.extra.outcome === "string" ? e.extra.outcome : "unknown";
    // this error leaves in the answer, not through emitError: it names --api, which was typed
    const err = new ToolError(e.code, withoutTypedKeys(e.message), { ...e.extra, outcome, transaction_hash: hash, transaction_bytes: bytes, ...common, ...tell(outcome) });
    return { code: err.code, out: err.toJSON() };
  }
  const { outcome, code, words } = judgePost(status, answer, hash, o.api, client.location);
  if (outcome !== "accepted") {
    const err = new ToolError(code, withoutTypedKeys(words), { http_code: status, api_response: answer, outcome, transaction_hash: hash, transaction_bytes: bytes, ...common, ...tell(outcome) });
    return { code: err.code, out: err.toJSON() };
  }
  return { code: 0, out: { success: true, ...fields, api_response: answer, ...extra, ...tell("accepted") } };
}

/**
 * The payload on one line, as it is posted: read back from the JSON that is posted, so that its version and type, which are
 * numbers of the language, are written as the whole numbers they are ("version": 1) and not as lineJson writes a number (1.0).
 */
const payloadLine = (payload: unknown): string => lineJson(readJson(stringifyJson(payload)));

function printAnswer(command: string, o: Options, code: number, out: Out): number {
  if (!o.verbose) jsonOut(out);
  else if (code !== 0)
    writeErr(`FAILED: ${out.error} (${errorClassOf(code)})\n${out.http_code ? `HTTP ${out.http_code}\n` : ""}Transaction hash:  ${out.transaction_hash ?? ""}\nTransaction bytes: ${out.transaction_bytes ?? ""}\n`);
  else if (out.offline)
    writeOut(`OFFLINE: transaction built and signed, not submitted\n\nTransaction hash:  ${out.transaction_hash}\nSigning version:   ${out.signing_version}` +
                         `${out.genesis_hash ? ` (genesis ${out.genesis_hash})` : ""}\nTimestamp:         ${out.timestamp}\nUnsigned bytes:    ${out.unsigned_bytes}\n` +
                         `Digest:            ${out.digest}\nSignature:         ${out.signature}\nTransaction bytes: ${out.transaction_bytes}\nPayload:           ${payloadLine(out.payload)}\n`);
  else writeOut(`SUCCESS: ${command} submitted!\n\nTransaction Hash: ${out.transaction_hash}\n`);
  return code;
}

const NUMBER_KINDS = ["int64", "uint64", "uint32", "uint8"];

async function runTransaction(def: TxDef, v: Record<string, string>, o: Options): Promise<number> {
  const typedKeys: string[] = DUTY_COMMANDS.includes(def.command) && isNodeKeyText(v[def.sender_key] ?? "") ? [def.sender_key] : [];
  if (typedNodeLayout(def.command, v)) typedKeys.push("node_privkey", "new_node_privkey");   // read as a node's key, proof line or name below
  if (def.command === "queue-attendance" && typedKeys.length === 0)
    throw usage("node_privkey: a queue attendance is signed by the node's typed key: ed25519:<64 hex characters>");
  for (const p of def.params) {
    if ((p.name === "recipient" && def.recipient === "required") || p.name === "receiver") continue;   // the envelope's recipient is read below, with --chain
    if (typedKeys.includes(p.name)) continue;   // read as a node's typed key below
    if ((v[p.name] ?? "") !== "" || p.required || p.min_bytes !== undefined) v[p.name] = validateParam(p, v[p.name] ?? "");
  }
  checkCommandOptions(def, o);
  Object.assign(v, o.opts);   // a command's own options, under their names with the two dashes
  const timestamp = o.timestamp !== null ? o.timestamp : BigInt(Math.floor(Date.now() / 1000));
  checkValues(def.command, v, timestamp);
  if (def.custom === "voucher_claim") return runVoucherClaim(def, v, o, timestamp);
  const sender = senderOf(def, v, o);
  checkNodeArgs(def, v, sender);
  let recipient: Uint8Array = new Uint8Array();
  const extra: Out = {};
  if (def.recipient === "required" || def.recipient.startsWith("from:")) {   // before anything is asked of the node
    // the envelope's recipient: the parameter `recipient`, read with --chain; or another parameter, read without it
    const named = def.recipient.startsWith("from:") ? def.recipient.slice(5) : "recipient";
    let r: ParsedAddress;
    try { r = parseAccount(v[named], named === "recipient" ? o.chain : "", named); } catch (e) {
      if (e instanceof NodeAccountError) throw usage(e.message);
      throw usage(`invalid ${named} address: ${(e as Error).message}`);
    }
    recipient = r.bytes;
    if (named === "recipient") { extra.recipient = r.display; extra.recipient_type = r.typeName; }
  }
  const files: Record<string, Uint8Array> = {};
  for (const p of def.params) {
    if (p.kind !== "file") continue;
    try { files[p.name] = readFileBytes(v[p.name]); } catch { throw usage("cannot read the file " + v[p.name]); }
  }
  const actions = def.custom === "batch" ? readBatch(def.command, v.file, files.file, o.chain) : [];
  if (def.custom === "batch") {   // the fee is paid per line, and what is signed is their sum
    const most = Math.min(actions.length, BATCH_MAX[def.command]);
    if (o.fee! * BigInt(most) >= I63)
      throw usage(`--fee ${o.fee} for each of the ${most} lines of a transaction is more than ${I63 - 1n}, the most a fee can be: nothing was signed`);
  }
  if (o.token !== null) {
    if (def.command !== "liquid-payment") throw usage("--token applies to liquid-payment only");
    const token = parseInteger(o.token, "int64", "--token");
    if (o.tokenNamed && parseInteger(v.token_id, "int64", "token_id") !== token) throw usage("token_id and --token disagree; give it once");
    v.token_id = token.toString();
  }
  const client = new Client(o.api, o.timeout);
  if (def.custom === "allowance_reply" && o.offline) throw usage("allowance-reply asks the node for the allowance; it does not run --offline");
  const ctx = await signingContextOf(o, client);
  await checkChain(def, v, o, client, ctx);
  if (def.custom === "batch") return runBatch(def, actions, o, client, ctx, sender, timestamp);
  if (def.custom === "voucher_create") return runVoucherCreate(def, v, o, client, ctx, sender, timestamp);
  const escrow = escrowOf(o);
  let built: Built = { type: def.type, recipient, body: new Uint8Array(), extra: {}, escrow, fee: null, feeTimes: 1 };
  if (def.custom !== null && CUSTOM.includes(def.custom)) {
    const size = utf8(o.message ?? "").length;
    built = await build(def, v, sender, ctx, { chain: o.chain, client: o.offline ? null : client, messageBytes: size + (o.encrypt && size ? SEALED_OVERHEAD : 0),
                                              escrowGiven: o.escrow !== null, feeGiven: o.feeGiven, readFile: readFileBytes });
    built.escrow = built.escrow || escrow;
    Object.assign(extra, built.extra);
  } else if (def.custom === "multisig" || def.custom === "settle") {
    // after the chain is known: nothing is asked for a chain that is not signed for
    if (def.custom === "multisig" && (v.inner_fee ?? "") === "") v.inner_fee = (await innerFee(o, client)).toString();
    const made = customBody({ def, params: v, sender, ctx, timestamp });
    built.body = made.body;
    Object.assign(extra, made.extra);
  } else {
    // a proof line names its own block: offline nothing is asked then; online the latest block says whether the line is too old
    const referenceBlock = needsReferenceBlock(def, v) || (def.needs_node && !o.offline) ? await client.latestBlock() : undefined;
    const bodyContext: BodyContext = { sender, files, computed: {} };
    Object.assign(extra, computeFields({ def, params: v, sender, ctx, timestamp, referenceBlock }, bodyContext));
    built.body = buildBody(def, v, bodyContext);
  }
  if (def.command === "claim-node") {
    const nodeName = typedKeys.includes("node_privkey") ? nodeArg(v.node_privkey).hash : keyPairFromSeed(v.node_privkey).publicKey;
    // the node's owner is the recipient; another claimer's claim carries the notice as its message (it replaces --message)
    const registry = await client.nodes();
    const notice = (delay?: bigint): { recipient: Uint8Array; message: string } => {
      try { return claimNotice(registry, nodeName, sender.accountBytes, delay); } catch (e) { throw new ToolError(ExitCode.internal, (e as Error).message); }
    };
    let n = notice();
    if (n.message) {   // someone else's claim: the notice states the chain's own wait, asked of the node only now
      const delay = ((await client.feeParams()) ?? {}).node_claim_delay_blocks;
      if (typeof delay === "bigint" && delay > 0n) n = notice(delay);
    }
    built.recipient = n.recipient; o.message = n.message;
  }
  for (const p of def.params) {
    if (def.custom === "escrow_fact" && ["a", "b", "c", "d"].includes(p.name)) continue;   // what the fact is made of is in body_hex (commands.md 7)
    // never a private key: kind privkey, and by name too, should a description ever mis-declare one
    if (!["privkey", "voucher", "file"].includes(p.kind) && !p.name.endsWith("privkey") && !p.name.endsWith("privkeys") && !(p.name in extra) && p.name !== "recipient") {
      const val = v[p.name];
      extra[p.name] = NUMBER_KINDS.includes(p.kind) && digitsOnly(val, true) ? BigInt(val) : val;
    }
  }
  if (def.command === "block-set" || def.command === "block-remove") extra.lines = built.extra.lines;
  if (def.command === "approve-escrow") {
    extra.escrowed_transaction_hash = v.transaction_hash;
    extra.transaction_id = transactionId(hexToBytes(v.transaction_hash));
    delete extra.transaction_hash;
  }
  extra.sender = def.custom !== "sender_list" ? sender.address : v.sender ?? "";
  if (extra.proof_verified === false) writeErr(PROOF_NOT_CHECKED + "\n");
  const ownFee = built.fee !== null && built.fee !== undefined;
  let fee = o.feeGiven || !ownFee ? o.fee! : built.fee!;
  if (!o.feeGiven) fee *= BigInt(built.feeTimes ?? 1);
  const { code, out } = await send(o, client, ctx, sender, { type: built.type, recipient: built.recipient, body: built.body, escrow: built.escrow ?? null }, timestamp, extra, fee, { ownFee });
  return printAnswer(def.command, o, code, out);
}

/** commands.md 3: one transaction after the other; the first that is not taken stops the run. One answer for all of them. */
async function runBatch(def: TxDef, actions: BatchAction[], o: Options, client: Client, ctx: SigningContext, sender: KeyPair, timestamp: bigint): Promise<number> {
  const command = def.command, per = BATCH_MAX[command];
  const rows: Out[] = [];
  let code = 0, sent = 0;
  for (let start = 0; start < actions.length; start += per) {
    const part = actions.slice(start, start + per);
    const row: Out = { index: rows.length + 1, first_line: part[0].line, last_line: part[part.length - 1].line, actions: part.length };
    const total = part.reduce((s, a) => s + a.amount, 0n);
    if (total < I63) row.total_amount = total;   // a greater sum is said by its absence, the same in every tool: each line pays what it says
    rows.push(row);
    if (code !== 0) { row.status = "not sent"; continue; }
    const fee = o.fee! * BigInt(part.length);
    let rc: number, out: Out;
    try {
      ({ code: rc, out } = await send(o, client, ctx, sender, { type: def.type, recipient: new Uint8Array(), body: batchBody(command, part), escrow: escrowOf(o) }, timestamp, {}, fee, { actions: part.length }));
    } catch (e) {   // stopped before anything was signed: the rows before it stand, so the answer is still the summary
      if (!(e instanceof ToolError)) throw e;
      rc = e.code; out = { ...e.toJSON(), outcome: "not_sent" };
    }
    row.fee = "fee" in out ? out.fee : fee;
    if ("transaction_hash" in out) row.transaction_hash = out.transaction_hash;
    if (rc === 0) {
      row.status = o.offline ? "signed (offline)" : "submitted";
      sent += part.length;
      if (o.offline) row.transaction_bytes = out.transaction_bytes;
      continue;
    }
    code = rc;
    const outcome = out.outcome;
    Object.assign(row, { status: outcome === "unknown" ? "unknown (check /status)" : outcome === "refused" ? "refused" : "not sent", exit_code: rc, error_class: errorClassOf(rc),
                         error: typeof out.error === "string" ? withoutTypedKeys(out.error) : out.error });
    if (outcome === "unknown") row.transaction_bytes = out.transaction_bytes;
  }
  if (!o.verbose) {
    const out: Out = { success: code === 0, command, lines: actions.length, lines_sent: sent, transactions: rows };
    if (code !== 0) { out.exit_code = code; out.error_class = errorClassOf(code); }
    jsonOut(out);
    return code;
  }
  writeOut(`${command}: ${actions.length} lines, ${rows.length} transaction(s)\n\n  #  lines        actions  total amount        fee         status            transaction hash\n`);
  for (const r of rows) {
    writeOut(`${String(r.index).padStart(3)}  ${`${r.first_line}-${r.last_line}`.padEnd(11)}  ${String(r.actions).padStart(7)}  ${String(r.total_amount ?? "-").padStart(18)}  ` +
                         `${String(r.fee ?? 0).padStart(10)}  ${String(r.status).padEnd(16)}  ${r.transaction_hash ?? "-"}\n`);
    if ("error" in r) writeOut(`     ${r.error}\n`);
  }
  writeOut(`\n${sent} of ${actions.length} lines ${o.offline ? "signed" : "submitted"}${code === 0 ? "" : "; stopped: " + errorClassOf(code)}\n`);
  return code;
}

/** commands.md 4.1: the QR texts, written before anything is signed, owner-only, as <path>.unconfirmed; the node's answer names it. */
class VoucherFile {
  readonly final: string;
  path: string;
  constructor(path: string, lines: string) {
    this.final = path; this.path = path + ".unconfirmed";
    let there = true;
    try { lstatSync(path); } catch { there = false; }
    if (there) throw usage(`cannot write the vouchers' QR texts: ${path} is there already (never overwritten): nothing was signed; name another place with --qr-file`);
    let made = false;
    try {
      const fd = openSync(this.path, constants.O_WRONLY | constants.O_CREAT | constants.O_EXCL, 0o600);   // one call: never a moment as another's
      made = true;
      try { writeSync(fd, Buffer.from(lines, "utf8")); fsyncSync(fd); } finally { closeSync(fd); }
      this.syncFolder();
    } catch {
      if (made) { try { unlinkSync(this.path); } catch { /* it is gone */ } }
      throw usage(`cannot write the vouchers' QR texts to ${this.path} (a new file, owner-only): nothing was signed; name another place with --qr-file`);
    }
  }
  private syncFolder(): void {   // the name too, not only the bytes, has to be on the disk
    if (process.platform === "win32") return;
    const fd = openSync(dirname(this.final) || ".", constants.O_RDONLY);
    try { fsyncSync(fd); } finally { closeSync(fd); }
  }
  private name(to: string): boolean {   // link and unlink, never rename: a rename would replace a file that is there
    try { linkSync(this.path, to); unlinkSync(this.path); this.syncFolder(); } catch { return false; }
    this.path = to;
    return true;
  }
  settle(outcome: string): Out {
    let state: string;
    if (outcome === "accepted") state = this.name(this.final) ? "accepted" : "accepted, not renamed";
    else if (outcome === "refused") {
      this.name(this.final + ".refused");
      state = "refused: not created; the keys of this refused attempt are kept in case the same signed transaction is sent again";
    } else state = "unconfirmed";
    return { qr_file: this.path, qr_file_state: state };
  }
  remove(): void { unlinkSync(this.path); }
}

const two = (n: number): string => String(n).padStart(2, "0");
/** A time as the calendar has it, UTC; "" when no calendar holds it (a Date ends 100 million days from 1970). */
function utcTime(seconds: bigint | number, compact: boolean): string {
  const d = new Date(Number(seconds) * 1000);
  if (Number.isNaN(d.getTime())) return "";
  const day = [d.getUTCFullYear(), two(d.getUTCMonth() + 1), two(d.getUTCDate())], time = [two(d.getUTCHours()), two(d.getUTCMinutes()), two(d.getUTCSeconds())];
  return compact ? `${day.join("")}-${time.join("")}` : `${day.join("-")} ${time.join(":")} UTC`;
}

async function runVoucherCreate(def: TxDef, v: Record<string, string>, o: Options, client: Client, ctx: SigningContext, sender: KeyPair, timestamp: bigint): Promise<number> {
  const count = Number(v.count), amount = BigInt(v.amount), life = BigInt(v.lifetime_blocks), tokenId = BigInt(v.token_id || "0");
  checkVoucherAmount(amount, tokenId);
  if (ctx.version !== 2) throw usage("a voucher's QR text names its chain: it needs the chain's genesis (a node, or --genesis <hex>)");
  const genesis = ctx.genesisHash;
  const pairs: KeyPair[] = [];
  for (let i = 0; i < count; i++) pairs.push(keyPairFromSeed(new Uint8Array(randomBytes(32))));   // from the system's randomness
  const first = bytesToHex(pairs[0].publicKey);
  const path = v["--qr-file"] || `vouchers-${utcTime(Math.floor(Date.now() / 1000), true)}-${first.slice(0, 8)}.txt`;
  // Before anything is signed: a creation never reaches a chain under keys nobody holds.
  const kept = new VoucherFile(path, pairs.map((k) => `${voucherQr(genesis, k.seed)}\t${amount}\t${bytesToHex(k.publicKey)}\n`).join(""));
  const held: Held = (outcome) => {
    const fields = kept.settle(outcome);
    const expires = outcome === "refused" ? utcTime(timestamp + TRANSACTION_EXPIRATION_SECONDS, false) : "";
    if (expires) fields.qr_file_expires = expires;   // a --timestamp no calendar holds: the answer goes without the date
    writeErr(`${fields.qr_file_state}: the QR texts are in ${fields.qr_file} (readable by you only). Each is its voucher's money: keep the file secret.\n`);
    return fields;
  };
  let answer: { code: number; out: Out };
  try {
    const body = voucherCreateBody(life, tokenId, pairs.map((k) => ({ key: k.publicKey, amount })));
    const extra: Out = { lifetime_blocks: life, token_id: tokenId.toString(), vouchers: pairs.map((k) => ({ claim_key: bytesToHex(k.publicKey), amount })) };
    answer = await send(o, client, ctx, sender, { type: def.type, recipient: new Uint8Array(), body, escrow: escrowOf(o) }, timestamp, extra,
                        o.feeGiven ? o.fee! : o.fee! * BigInt(count), { held });
  } catch (e) {   // raised before anything was signed (a failed submission is returned): no creation can use these keys
    if (e instanceof ToolError) kept.remove();
    throw e;
  }
  // anything else that ends the run (an interrupt while the node is asked) leaves the file: the creation may be on its way
  return printAnswer(def.command, o, answer.code, answer.out);
}

async function runVoucherClaim(def: TxDef, v: Record<string, string>, o: Options, timestamp: bigint): Promise<number> {
  const qr = parseVoucherQr(v.voucher_qr);
  const sender = keyPairFromSeed(qr.seed);
  if (o.offline) throw usage("voucher-claim asks the node for the voucher; it does not run --offline");
  let receiver: Uint8Array;
  try { receiver = parseAccount(v.receiver, o.chain, "receiver").bytes; } catch (e) {
    if (e instanceof NodeAccountError) throw usage(e.message);
    throw usage(`invalid receiver address: ${(e as Error).message}`);
  }
  const client = new Client(o.api, o.timeout);
  const ctx = await signingContextOf(o, client);
  if (ctx.version !== 2 || bytesToHex(ctx.genesisHash.slice(0, 4)) !== qr.chain) throw usage(`this voucher is for another network (its chain's genesis begins ${qr.chain})`);
  const found = await openVouchers(client, sender.publicKey, v["--create-tx-id"] ?? "");
  const tried: Out[] = [];
  o.feeGiven = o.fee !== null;
  let code = 0, out: Out = {}, i = 0;
  for (; i < found.length; i++) {
    const voucher = found[i];
    const createTxId = BigInt(voucher.create_tx_id as string);   // openVouchers saw that it is a whole number of 64 bits in a text
    // the node's figure, as it stands or not at all; not looked at when a fee was given. No ceiling: a block takes a claim's minimum.
    const fee = o.feeGiven ? o.fee! : namedFee(voucher, ["claim_declare_fee", "claim_allowance"], "voucher");
    const extra: Out = { claim_key: bytesToHex(sender.publicKey), create_tx_id: createTxId.toString(), amount: voucher.amount ?? 0n, yield: voucher.claim_yield ?? 0n,
                         receiver: v.receiver, open_vouchers: found.length, tried: tried.slice() };
    ({ code, out } = await send(o, client, ctx, sender, { type: def.type, recipient: receiver, body: new ByteWriter().i64(createTxId).finish(), escrow: escrowOf(o) }, timestamp, extra, fee, { ownFee: true }));
    if (code === 0 || out.outcome !== "refused" || i + 1 === found.length) break;   // only a refusal moves on to the next open voucher
    tried.push({ create_tx_id: createTxId.toString(), transaction_hash: out.transaction_hash, refused: out.error });
  }
  if (code === 0 && i + 1 < found.length) writeErr(`${found.length - i - 1} more open voucher(s) under this key, yours too: run voucher-claim again for the next\n`);
  return printAnswer(def.command, o, code, out);
}

/** A command of spec/helpers.json: nothing is sent to the chain (cancel-pending asks one node to forget a transaction). */
async function runHelperCommand(def: HelperDef, v: Record<string, string>, o: Options): Promise<number> {
  for (const name of Object.keys(o.opts)) if (!def.options.includes(name.slice(2))) throw usage(`${name} does not apply to ${def.command}`);
  Object.assign(v, o.opts);
  const client = new Client(o.api, o.timeout);
  const timestamp = o.timestamp !== null ? o.timestamp : BigInt(Math.floor(Date.now() / 1000));
  const { code, out, verbose } = await runHelper(def.command, v, { client, context: () => signingContextOf(o, client), offline: o.offline, chain: o.chain, timestamp, readFile: readFileBytes });
  if (o.verbose) {
    writeOut(verbose);
    if (typeof out.hint === "string") writeErr(`Hint: ${out.hint}\n`);
  } else jsonOut(out);
  return code;
}

/** Run zbc-cli with these arguments; the exit code. `streams`: a text in the place of standard input, and where the output goes. */
export async function main(argv: string[], streams: Streams = {}): Promise<number> {
  givenStdin = streams.stdin ?? null;
  writeOut = streams.out ?? ((text: string): void => { process.stdout.write(text); });
  writeErr = streams.err ?? ((text: string): void => { process.stderr.write(text); });
  setDefaultTransport(nodeTransport);
  forgetTyped();
  noteTyped(...argv);
  noteTyped(...TYPED_VARIABLES.map(env));
  if (argv.length === 0) {
    writeOut("ZooBC unified transaction CLI\nUsage: zbc-cli <command> <params...> [--api URL] [--fee N] [--timeout S] [--verbose] [--json-input]\n" +
                         "       zbc-cli list   (show all commands)      zbc-cli <command> --help  (options, env vars, exit codes)\n");
    return ExitCode.usage;
  }
  const cmd = argv[0];
  if (cmd === "help" && argv.length >= 2) return printHelp(argv[1]);
  if (cmd === "list" || cmd === "--help" || cmd === "-h" || cmd === "help") { printList(); return 0; }
  const c = commandOf(cmd);
  if (!c) { writeErr(`Unknown command: ${withoutTypedKeys(cmd)} (try \`zbc-cli list\`)\n`); return ExitCode.usage; }
  let verbose = false;
  try {
    const { positional, o } = parseArgs(argv.slice(1));
    verbose = o.verbose;
    if (o.help) { printUsage(cmd, c.params); return 0; }
    const values = resolveParams(c.params, positional, o);
    verbose = o.verbose;
    // The node's URL is read once, before anything is asked (cli-contract.md 2). With --offline it is not looked at, but for the
    // one refusal that holds there too: a URL that is nothing but hex characters is a key in the wrong place.
    // A ZBC_API that is no UTF-8 reaches a program of Node with U+FFFD in it, and that URL is another one (no URL is written with it).
    if (!o.offline && o.api.includes("\ufffd") && o.api === env("ZBC_API")) throw usage("ZBC_API is not valid UTF-8; it is not repeated here, and nothing was asked, signed or sent");
    const refused = nodeUrl(o.api).refused;
    if (refused && (!o.offline || urlMayBeAKey(o.api))) throw usage("--api: " + refused);
    if (cmd === "sign-message") return await runSignMessage(values, o);
    if (cmd === "verify-message") return await runVerifyMessage(values, o);
    if (cmd === "decrypt-message") return runDecryptMessage(values, o);
    const helper = HELPERS.get(cmd);
    if (helper) return await runHelperCommand(helper, values, o);
    return await runTransaction(COMMAND_BY_NAME.get(cmd)!, values, o);
  } catch (e) {
    if (e instanceof ToolError) return emitError(e, verbose);
    return emitError(new ToolError(ExitCode.internal, e instanceof Error ? e.message : String(e)), verbose);   // anything else is an internal error, reported as such
  }
}

/** Write what is left of the output, then end with the exit code: a socket that a node never answered must not keep the run. */
function leave(code: number): void {
  process.exitCode = code;
  process.stdout.write("", () => process.stderr.write("", () => process.exit(code)));
}
/**
 * An argument that is no UTF-8 (cli-contract.md 1): Node has put U+FFFD in the place of its bytes and gives no way to read them. Where the
 * system shows the bytes of the command line, a U+FFFD that was typed is known from one of these; elsewhere every one is refused.
 */
function argumentIsNoUtf8(argv: readonly string[]): boolean {
  if (!argv.some((a) => a.includes("\ufffd"))) return false;
  try { new TextDecoder("utf-8", { fatal: true }).decode(readFileSync("/proc/self/cmdline")); return false; } catch { return true; }
}
function run(argv: string[]): Promise<number> {
  if (!argumentIsNoUtf8(argv)) return main(argv);
  return Promise.resolve(emitError(usage("an argument of the command line is not valid UTF-8; it is not repeated here, and nothing was signed"), argv.includes("--verbose") || argv.includes("-v")));
}
const isMain = process.argv[1] && /(^|[\\/])(cli\.js|zbc-cli)$/.test(process.argv[1]);
if (isMain) run(process.argv.slice(2)).then(leave, (e) => { process.stderr.write(`Error: ${e instanceof Error ? e.message : String(e)}\n`); leave(1); });
