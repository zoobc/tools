// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/** The node/gateway HTTP client (spec/api.md): node info, submit, status, transaction, account, latest block. */
import { classifyNodeError, ExitCode, ToolError } from "./errors.js";
import { typedNodeKeys } from "./node-key.js";
import { SigningContext, SubmitPayload } from "./transaction.js";
import { bytesToHex, hexToBytes, isHex } from "./util/bytes.js";
import { isObject, Json, lineJson, readJson, stringifyJson } from "./util/json.js";

/** An answer of a node is read up to 4 MiB; a longer one is no answer of a node (api.md). */
export const ANSWER_LIMIT = 4 * 1024 * 1024;

/** What a transport gives back: the status, the header Location ("" without one) and the body's bytes, at most `limit` + 1 of them. */
export interface HttpAnswer { status: number; location: string; raw: Uint8Array }
/**
 * No answer: `timeout` (a wait on the node ran out), `never_connected` (nothing was sent: no such host, refused, no TLS) or
 * `broken` (it broke after connecting, or the answer ended before the length its header names).
 */
export class TransportError extends Error {
  readonly kind: "timeout" | "never_connected" | "broken";
  constructor(kind: "timeout" | "never_connected" | "broken", message: string) { super(message); this.kind = kind; }
}
/**
 * One request and its whole answer. It follows no redirect, whatever the method; it reads at most `limit` + 1 bytes of the
 * body; an answer that ends before the length its header names (or a chunked one without its last chunk) is a `broken`
 * TransportError, never a shorter answer; `timeoutMs` bounds each wait on the node (to connect, to send, for the next part of
 * its answer), not the whole call.
 */
export type Transport = (method: string, url: string, headers: Record<string, string>, body: Uint8Array | null, timeoutMs: number, limit: number) => Promise<HttpAnswer>;

/**
 * The transport on `fetch`, for a browser. In Node the package's default and the command line's is the one of node-http.ts,
 * because Node's fetch does not keep one rule of a Transport: a chunked answer that ends without its last chunk and was sent
 * with `Connection: close` comes out of it as a whole answer (measured on Node 22). Who gives this transport to a Client in Node
 * signs for such an answer; an answer short of its Content-Length, a redirect and the 4 MiB are kept by it there too.
 */
export const fetchTransport: Transport = async (method, url, headers, body, timeoutMs, limit) => {
  const ctl = new AbortController();
  let timedOut = false, connected = false;
  let timer = setTimeout(() => { timedOut = true; ctl.abort(); }, timeoutMs);
  const again = (): void => { clearTimeout(timer); timer = setTimeout(() => { timedOut = true; ctl.abort(); }, timeoutMs); };
  try {
    const res = await fetch(url, { method, headers, body: body as BodyInit | null, signal: ctl.signal, redirect: "manual", cache: "no-store" });
    connected = true;
    again();
    const status = res.type === "opaqueredirect" ? 302 : res.status;
    const location = res.headers.get("location") ?? "";
    const named = res.headers.get("content-length");
    const parts: Uint8Array[] = [];
    let n = 0;
    const reader = res.body ? res.body.getReader() : null;
    while (reader && n <= limit) {
      const { done, value } = await reader.read();
      if (done) break;
      again();
      parts.push(value);
      n += value.length;
    }
    if (reader && n > limit) void reader.cancel().catch(() => undefined);
    const raw = new Uint8Array(Math.min(n, limit + 1));
    let o = 0;
    for (const p of parts) { const part = p.subarray(0, raw.length - o); raw.set(part, o); o += part.length; }
    // a body that was not packed on the way and is shorter than its header names was not received
    if (n <= limit && named !== null && /^[0-9]+$/.test(named) && !res.headers.get("content-encoding") && method !== "HEAD" && status !== 204 && status !== 304 && Number(named) > n)
      throw new TransportError("broken", `the answer ended ${Number(named) - n} bytes before the length it names`);
    return { status, location, raw };
  } catch (e) {
    if (e instanceof TransportError) throw e;
    if (timedOut) throw new TransportError("timeout", "timed out");
    throw new TransportError(connected ? "broken" : "never_connected", (e as Error).message || String(e));
  } finally {
    clearTimeout(timer);
  }
};

let defaultTransport: Transport = fetchTransport;
/** The transport every Client made after this call uses, unless it is given its own. The package's entry in Node (index.node.ts) names the one of node-http.ts. */
export function setDefaultTransport(t: Transport): void { defaultTransport = t; }

// A host that is nothing but hex characters, 48 or more, with or without 0x before them, names no machine: it is a value from
// another place, and asking it would carry it to a name server (cli-contract.md 2).
const HEX_HOST = /^(?:0[xX])?[0-9a-fA-F]{48,}$/;
const NO_MACHINE_START = "the node URL is refused: it is nothing but ";
export const noMachine = (hexCharacters: number): string => `${NO_MACHINE_START}${hexCharacters} hex characters, which names no machine. ` +
  "They are not repeated: they may be a key given in the wrong place. Nothing was asked of it";

/**
 * The host as the URL class reads it, which is what is looked up: a soft hyphen or a zero-width space is gone from it, a fullwidth
 * letter is a plain one, %63 is c, and letters outside ASCII are converted. The host as it is written where that class takes none.
 */
function hostAsRead(host: string): string {
  // with a name behind it, which is taken off again: a host of digits or with 0x alone is read as an IPv4 number, and refused as too large
  try { return new URL(`http://${host}.x/`).hostname.slice(0, -2); } catch { return host; }
}

/** The URL is refused because its host is nothing but hex characters: so also when nothing would be asked of it (--offline). */
export function urlMayBeAKey(url: string): boolean {
  return nodeUrl(url).refused.startsWith(NO_MACHINE_START);
}

/**
 * A node's URL as every tool reads it (cli-contract.md 2): `url` is the URL that is asked, or `refused` says why it is not, in
 * the C++ tools' words. http or https, and http when the text has no scheme; a host; a port from 1 to 65535 in digits, else the
 * scheme's; a path, kept as the API's prefix. Refused: another scheme, no host, '@', '?', '#', a backslash, a space or a
 * control character, a port that is no number, an IPv6 address without its closing bracket, and a host that is nothing but 48
 * or more hex characters, as it is written or as it would be looked up (a key in the place of the address: it is never looked
 * up, and the refusal does not repeat it).
 */
export function nodeUrl(url: string): { url: string; refused: string } {
  const refused = (why: string): { url: string; refused: string } => ({ url: "", refused: `the node URL ${url} ${why}` });
  let scheme = "http", rest = url;
  if (url.slice(0, 8).toLowerCase() === "https://") { scheme = "https"; rest = url.slice(8); }
  else if (url.slice(0, 7).toLowerCase() === "http://") rest = url.slice(7);
  else if (url.includes("://")) return refused("is neither http:// nor https://");
  const slash = rest.indexOf("/");
  const authority = slash < 0 ? rest : rest.slice(0, slash);
  const path = slash < 0 ? "" : rest.slice(slash);
  const bad = (c: string): boolean => { const o = c.codePointAt(0)!; return o < 0x21 || o === 0x7f || c === "\\"; };
  if ([...authority].some((c) => bad(c) || "@?#".includes(c)))
    return refused("is refused: its host part holds '@', '?', '#', a backslash, a space or a control character");
  if ([...path].some((c) => bad(c) || "?#".includes(c)))
    return refused("is refused: its path holds '?', '#', a backslash, a space or a control character");
  let port: string | null = null, host: string, named: string;
  if (authority.startsWith("[")) {
    const close = authority.indexOf("]");
    if (close < 0) return refused("opens an IPv6 address with '[' and does not close it");
    host = authority.slice(1, close);
    const after = authority.slice(close + 1);
    if (after) {
      if (after[0] !== ":") return refused("has something after its IPv6 address that is not a port");
      port = after.slice(1);
    }
    if (!/^[0-9a-fA-F:.]*$/.test(host)) return refused("has a malformed IPv6 address");
    named = `[${host.toLowerCase()}]`;
  } else {
    const colon = authority.indexOf(":");
    host = colon < 0 ? authority : authority.slice(0, colon);
    if (colon >= 0) {
      port = authority.slice(colon + 1);
      if (port.includes(":")) return refused("has more than one ':' (an IPv6 address goes in brackets)");
    }
    named = host.toLowerCase();
  }
  if (!host) return refused("names no host");
  if (HEX_HOST.test(host)) return { url: "", refused: noMachine(host.length) };
  const asked = hostAsRead(named);
  if (HEX_HOST.test(asked)) return { url: "", refused: noMachine(asked.length) };
  if (port !== null && !(/^[0-9]{1,5}$/.test(port) && Number(port) >= 1 && Number(port) <= 65535)) return refused("has a port that is not a number from 1 to 65535");
  return { url: `${scheme}://${named}${port !== null ? ":" + Number(port) : ""}${path.replace(/\/+$/, "")}`, refused: "" };
}

/** The upper-case code of a gateway's own refusal, made before it forwards anything; "" for anything else. */
function gatewayCode(answer: unknown): string {
  if (!isObject(answer) || "success" in answer || "code" in answer) return "";
  const code = answer.error;
  return typeof code === "string" && /^[A-Z][A-Z0-9_]{0,63}$/.test(code) ? code : "";
}

export type Outcome = "accepted" | "refused" | "not_sent" | "unknown";

/**
 * What the answer to a submission says (api.md 2a): the outcome, the exit code and the words. `answer` is the JSON as
 * `readJson` gives it, or the text; `api` the address the submission went to and `location` the header of a redirect, for the words.
 */
export function judgePost(status: number, answer: unknown, txHash = "", api = "", location = ""): { outcome: Outcome; code: number; words: string } {
  const obj = isObject(answer) ? answer : null;
  const said = obj && typeof obj.error === "string" ? obj.error : "";
  const code = gatewayCode(answer);
  if (status >= 200 && status < 300) {
    if (!txHash || (obj && "transaction_hash" in obj && text(obj.transaction_hash).toLowerCase() === txHash)) return { outcome: "accepted", code: 0, words: "" };
    return { outcome: "unknown", code: ExitCode.rejected, words: `the API answered HTTP ${status} without naming this transaction (no matching transaction_hash): it may not be a ZooBC node` };
  }
  const words = said || (typeof answer === "string" ? answer : lineJson(answer));
  if (status >= 300 && status < 400)
    return { outcome: "not_sent", code: ExitCode.node_unreachable, words: `the API at ${api} answered a redirect (HTTP ${status} to ${location || "no Location"}) and took nothing; give the address it names as --api` };
  if (status >= 500) return { outcome: status === 503 && said && !code ? "not_sent" : "unknown", code: ExitCode.node_busy, words };
  if (status === 429) return { outcome: "not_sent", code: ExitCode.node_busy, words };
  if (code) return { outcome: "not_sent", code: ExitCode.node_unreachable, words: `the gateway did not forward it (HTTP ${status} ${code}: ${"message" in obj! ? text(obj!.message) : ""}): no node received it from this request` };
  if (said) return { outcome: "refused", code: classifyNodeError(status, said), words: said };
  return { outcome: "unknown", code: ExitCode.node_unreachable, words: `the API answered HTTP ${status} in no node's words (${[...words].slice(0, 200).join("")}): whether a node received it is unknown` };
}

/** A JSON value as a text an error or a comparison uses: a text as it is, anything else as its JSON. */
function text(v: unknown): string {
  return typeof v === "string" ? v : v === null ? "None" : v === true ? "True" : v === false ? "False" : lineJson(v);
}

/** The API answered node/info and named no chain to sign for. */
export class NoChainNamed extends ToolError {}
/** The API's answer is longer than ANSWER_LIMIT: it was not read to its end. */
export class AnswerTooLong extends ToolError {}

const HEADERS = { Accept: "application/json", "User-Agent": "zbc-cli/1.0" };
const utf8Strict = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const utf8Loose = new TextDecoder("utf-8", { ignoreBOM: true });
const first200 = (s: string): string => [...s.slice(0, 400)].slice(0, 200).join("");
/** A text as one part of a URL's path or query: letters, digits and _ . - ~ stay. */
const quote = (s: string): string => encodeURIComponent(s).replace(/[!*'()]/g, (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase());

export interface ClientOptions {
  /** Base URL, e.g. https://gateway.example or http://localhost:8080; a path is kept. */
  api?: string;
  /** Seconds each wait on the node may take. Default 20. */
  timeoutSeconds?: number;
  /** The transport; the default is the one on `fetch` in a browser and the one on Node's http in Node (or what `setDefaultTransport` named). */
  transport?: Transport;
}
export type TxStatus = { transaction_hash: string; status: string; http_code: number; [k: string]: unknown };

export class Client {
  /** As it was given: the words of an error name it so. */
  readonly givenApi: string;
  /** The URL that is asked. */
  readonly api: string;
  /** Why the URL is refused ("" when it is not): no request is ever made. */
  readonly refused: string;
  /** The header Location of the last answer: where a redirect points, which is reported and never followed. */
  location = "";
  readonly timeoutSeconds: number;
  private readonly transport: Transport;
  constructor(opts: ClientOptions | string = {}, timeoutSeconds?: number) {
    const o = typeof opts === "string" ? { api: opts, timeoutSeconds } : opts;
    this.givenApi = o.api ?? "http://localhost:8080";
    const u = nodeUrl(this.givenApi);
    this.api = u.url; this.refused = u.refused;
    this.timeoutSeconds = o.timeoutSeconds ?? 20;
    this.transport = o.transport ?? defaultTransport;
  }

  /** The system's words for a failed connection, with the host as it was given: they name it as it was looked up, and that form of a typed key would not be known as one. */
  private reason(words: string): string {
    const host = /^https?:\/\/([^:/]*)/.exec(this.api)?.[1] ?? "", asked = hostAsRead(host);
    return asked === host || asked === "" ? words : words.split(asked).join(host);
  }

  /** One request: the status, the body as a text and as JSON (undefined when it is none). */
  async call(method: string, path: string, body?: string): Promise<{ status: number; text: string; json: Json | undefined }> {
    if (this.refused) throw new ToolError(ExitCode.usage, "--api: " + this.refused, { outcome: "not_sent" });
    const headers: Record<string, string> = { ...HEADERS };
    if (body !== undefined) headers["Content-Type"] = "application/json";
    let answer: HttpAnswer;
    try {
      answer = await this.transport(method, this.api + path, headers, body === undefined ? null : new TextEncoder().encode(body), this.timeoutSeconds * 1000, ANSWER_LIMIT);
    } catch (e) {
      const kind = e instanceof TransportError ? e.kind : "never_connected";
      if (kind === "timeout") throw new ToolError(ExitCode.timeout, `Timed out: ${path} on ${this.api}`);
      const extra: Record<string, unknown> = kind === "never_connected" ? { outcome: "not_sent" } : {};   // else: whether a node took what was sent is not known
      throw new ToolError(ExitCode.node_unreachable, `Connection failed: ${path} on ${this.api}: ${this.reason((e as Error).message)}`, extra);
    }
    this.location = answer.location;
    if (answer.raw.length > ANSWER_LIMIT)   // whether a node took what was sent is not known
      throw new AnswerTooLong(ExitCode.node_unreachable, `the answer of ${this.givenApi} to ${path.split("?")[0]} is longer than 4 MiB (${ANSWER_LIMIT} bytes) and was not read to its end: ` +
                              "that is no answer of a ZooBC node");
    // a body that is not wholly JSON (api.md: bad UTF-8, NaN, half of a surrogate pair) is read as one that is no JSON at all
    let textOf: string, json: Json | undefined;
    try { textOf = utf8Strict.decode(answer.raw); json = readJson(textOf); } catch { textOf = utf8Loose.decode(answer.raw); json = undefined; }
    return { status: answer.status, text: textOf, json };
  }

  /** GET a route: the HTTP status and the JSON (undefined when it is none). `quiet`: no answer at all is status 0 instead of an error. */
  async getJson(path: string, quiet = false): Promise<{ status: number; json: Json | undefined }> {
    try { const r = await this.call("GET", path); return { status: r.status, json: r.json }; } catch (e) {
      if (quiet && e instanceof ToolError) return { status: 0, json: undefined };
      throw e;
    }
  }

  /** GET a route whose answer is a JSON object; any other answer is an error with the contract's exit code. */
  async getOrRaise(path: string): Promise<{ [key: string]: Json }> {
    const { status, text: body, json } = await this.call("GET", path);
    if (status !== 200 || !isObject(json)) {
      const why = isObject(json) && "error" in json ? lineJson(json.error) : first200(body);
      throw new ToolError(status >= 500 ? ExitCode.node_busy : status === 404 ? ExitCode.not_found : ExitCode.rejected, `the node answered HTTP ${status}: ${why}`, { http_code: status });
    }
    return json;
  }

  /** DELETE /api/v1/transactions/pending/<hash> (commands.md 12.6): the HTTP status and the JSON or the text. */
  async cancelPending(txHash: string, signature: Uint8Array, timestamp: bigint | number): Promise<{ status: number; body: Json }> {
    const r = await this.call("DELETE", "/api/v1/transactions/pending/" + txHash, stringifyJson({ signature: bytesToHex(signature), timestamp: BigInt(timestamp) }));
    return { status: r.status, body: r.json !== undefined ? r.json : r.text };
  }

  /** GET /api/v1/node/info: the JSON as the node gave it ({} when it is none). */
  async nodeInfo(): Promise<Json> {
    const { status, json } = await this.call("GET", "/api/v1/node/info");
    if (status !== 200)
      throw new ToolError(status >= 500 ? ExitCode.node_busy : ExitCode.node_unreachable,
                          `cannot read /api/v1/node/info from ${this.givenApi} (HTTP ${status}) to learn which chain to sign for; pass --genesis <hex> to sign for a known chain`, { http_code: status });
    return json !== undefined ? json : {};
  }

  /** GET /api/v1/blockchain/fee-params: which node keys the chain has (node-key.ts typedNodeKeys); null when it cannot be read. */
  async feeParams(): Promise<{ [key: string]: Json } | null> {
    try {
      const { status, json } = await this.call("GET", "/api/v1/blockchain/fee-params");
      return status === 200 && isObject(json) ? json : null;
    } catch (e) { if (e instanceof ToolError) return null; throw e; }
  }

  /** GET /api/v1/blockchain/estimate-fee: the least fee of a transaction of these sizes (api.md 3c); null when it cannot be read. */
  async estimateFee(query: Record<string, string | number | bigint>): Promise<bigint | null> {
    let j: Json | undefined, status: number;
    try {
      const q = Object.keys(query).map((k) => `${quote(k)}=${quote(String(query[k]))}`).join("&");
      ({ status, json: j } = await this.call("GET", "/api/v1/blockchain/estimate-fee?" + q));
    } catch (e) { if (e instanceof ToolError) return null; throw e; }
    const fee = status === 200 && isObject(j) ? j.minimum_fee : undefined;
    // a price is a whole number from 0 up that fits 64 bits: -1, "5", 1e30, 5.5, true are no answer, never a low price
    return typeof fee === "bigint" && fee >= 0n && fee < 1n << 64n ? fee : null;
  }

  /**
   * The chain to sign for, as the node names it (api.md 1): `signing_version`, a JSON integer of 2 or more that fits 64 bits
   * (read at its full width from the text, never cut to 32 bits and never through a number that rounds: 2.0 and 1e1 are none),
   * and a genesis hash of 64 hex characters. Any other answer names no chain: NoChainNamed, exit 3. Never the legacy digest.
   */
  async signingRule(): Promise<SigningContext> {
    const info = await this.nodeInfo();
    const version = isObject(info) ? info.signing_version : undefined, g = isObject(info) ? info.genesis_hash : undefined;
    if (!(typeof version === "bigint" && version >= 2n && version < 1n << 64n && typeof g === "string" && isHex(g, 64)))
      throw new NoChainNamed(ExitCode.node_unreachable, `the API at ${this.givenApi} does not name a chain to sign for (no signing_version 2 and genesis hash in ` +
                             "/api/v1/node/info); pass --genesis <hex> to sign for a known chain");
    return { version: 2, genesisHash: hexToBytes(g), typedNodeKeys: typedNodeKeys(info as Record<string, unknown>) };
  }

  /** POST /api/v1/transactions: the HTTP code and the JSON or the text; `judgePost` says what it means. Throws ToolError without an answer. */
  async submit(payload: SubmitPayload | Record<string, unknown>): Promise<{ status: number; body: Json }> {
    const r = await this.call("POST", "/api/v1/transactions", stringifyJson(payload));
    return { status: r.status, body: r.json !== undefined ? r.json : r.text };
  }

  /** The node's answer to an accepted transaction. Give its hash (hex): an answer that does not name it is no acceptance. */
  async submitOrRaise(payload: SubmitPayload | Record<string, unknown>, txHash = ""): Promise<Json> {
    const { status, body } = await this.submit(payload);
    const { outcome, code, words } = judgePost(status, body, txHash, this.givenApi, this.location);
    if (outcome !== "accepted") throw new ToolError(code, words, { http_code: status, api_response: body, outcome });
    return body;
  }

  /** GET /api/v1/transactions/<hash>/status; a 404 answers status not_found rather than throwing. */
  async status(txHash: string): Promise<TxStatus> {
    const { status, text: body, json } = await this.call("GET", `/api/v1/transactions/${txHash}/status`);
    if (status !== 200 && status !== 404) throw new ToolError(classifyNodeError(status, body), body, { http_code: status, api_response: json !== undefined ? json : body });
    return { transaction_hash: txHash, status: status === 404 ? "not_found" : "unknown", ...(isObject(json) ? json : {}), http_code: status } as TxStatus;
  }

  async transaction(txHash: string): Promise<Json> {
    const { status, text: body, json } = await this.call("GET", `/api/v1/transactions/${txHash}`);
    if (status !== 200)
      throw new ToolError(status === 404 ? ExitCode.not_found : classifyNodeError(status, body), status === 404 ? "Transaction not found" : body, { http_code: status, api_response: json !== undefined ? json : body });
    return json as Json;
  }

  async account(address: string): Promise<Json> {
    const { status, text: body, json } = await this.call("GET", `/api/v1/accounts/${quote(address)}`);
    if (status !== 200)
      throw new ToolError(status === 404 ? ExitCode.not_found : classifyNodeError(status, body), status === 404 ? "Account not found" : body, { http_code: status, api_response: json !== undefined ? json : body });
    return json as Json;
  }

  /** GET /api/v1/nodes: the node registry, each node with its node_public_key (the key hash on a chain with typed node keys) and owner account_address (hex). */
  async nodes(): Promise<Json> {
    const { status, json } = await this.call("GET", "/api/v1/nodes");
    if (status !== 200) throw new ToolError(ExitCode.internal, "Failed to fetch the registered node owner from " + this.api, { http_code: status });
    if (json === undefined) throw new ToolError(ExitCode.internal, "Cannot read the registered node owner: the reply is not JSON");
    return json;
  }

  /** The hash and height of the latest block, from `block_hash` (node) or `hash` (gateway). */
  async latestBlock(): Promise<{ hash: Uint8Array; height: number }> {
    const { status, json } = await this.call("GET", "/api/v1/blocks/latest");
    const j = isObject(json) ? json : {};
    const h = j.block_hash === undefined || j.block_hash === null || j.block_hash === "" ? j.hash : j.block_hash;   // a block_hash of another kind is no answer
    const height = j.height;   // it goes into the signed proof of ownership as four bytes: a whole number they hold, or nothing is signed
    if (status !== 200 || typeof h !== "string" || !isHex(h, 64) || typeof height !== "bigint" || height < 0n || height > 0xffffffffn) throw new ToolError(ExitCode.internal, "Failed to fetch latest block from " + this.api, { http_code: status });
    return { hash: hexToBytes(h), height: Number(height) };
  }
}
