// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/**
 * Parameter validation and the generic body serialiser, driven by the transaction descriptions
 * of spec/transactions (the encodings of index.json). Fields marked `computed` are produced by
 * the hooks in custom.ts.
 */
import { isNodeName, NODE_NAME, NodeAccountError, parseAccount, parseKey32 } from "./address.js";
import { keyPairFromSeed, KeyPair } from "./keys.js";
import { mayBeAKey, usage } from "./errors.js";
import { ByteWriter, hexToBytes, isHex, utf8 } from "./util/bytes.js";
import { stripOf } from "./util/text.js";
import { FieldDef, ParamDef, TxDef } from "./spec.js";

const INT_LIMITS: Record<string, [bigint, bigint]> = {
  int64: [-(1n << 63n), (1n << 63n) - 1n], uint64: [0n, (1n << 64n) - 1n], uint32: [0n, (1n << 32n) - 1n], uint8: [0n, 255n],
};

/** A refused value as an error text repeats it: never one that may be a private key given in the wrong place. */
export function shown(value: string): string {
  return mayBeAKey(value) ? "a text that may be a private key (not repeated here)" : `"${value}"`;
}

/**
 * A whole number as it is written (cli-contract.md 7): the digits 0 to 9 and nothing else, `minus`: with a minus in front or
 * without. No plus sign, no space or line end before or after, no digit of another script.
 */
export function digitsOnly(text: string, minus = false): boolean {
  let i = minus && text.startsWith("-") ? 1 : 0;
  if (i === text.length) return false;
  for (; i < text.length; i++) { const c = text.charCodeAt(i); if (c < 48 || c > 57) return false; }
  return true;
}

export function parseInteger(value: string, kind: string, name: string): bigint {
  if (!digitsOnly(value, true)) throw usage(`${name} must be a whole number, got ${shown(value)}`);
  const v = BigInt(value);
  // the minus, not the value: -0 too; before the range, which would say less
  if (value.startsWith("-") && (kind === "uint64" || kind === "uint32" || kind === "uint8")) throw usage(`${name} must not be negative, got: ${value}`);
  const lim = INT_LIMITS[kind] ?? INT_LIMITS.int64;
  if (v < lim[0] || v > lim[1]) throw usage(`${name} is out of range for ${kind}`);
  return v;
}

/** Check one parameter value against its kind; returns the value to keep. */
export function validateParam(p: ParamDef, value: string): string {
  // the bounds of the description (transactions/README.md, the row `params`), in this one place and before anything is asked
  const size = utf8(value).length;
  if (size < (p.min_bytes ?? 0)) throw usage(size === 0 ? `${p.name} must not be empty` : `${p.name} must be at least ${p.min_bytes} bytes long`);
  if (p.max_bytes !== undefined && size > p.max_bytes) throw usage(`${p.name} must be at most ${p.max_bytes} bytes long, got ${size}`);
  switch (p.kind) {
    case "privkey": {
      const keys = p.list ? splitList(value) : [value];
      if (keys.length === 0 || !keys.every((k) => isHex(k, 64)))
        throw usage(p.list ? `${p.name} must be private keys of 64 hex characters, comma separated` : `${p.name} must be 64 hex characters (a 32-byte private key)`);
      return value;
    }
    case "address": {
      let account: Uint8Array;
      try { account = parseAccount(value, "", p.name).bytes; } catch (e) {
        if (e instanceof NodeAccountError) throw usage(e.message);
        throw usage(`invalid ${p.name}: ${(e as Error).message}`);
      }
      if (p.zbc_only && (account[0] | account[1] | account[2] | account[3]) !== 0) throw usage(`invalid ${p.name}: a ZooBC account (ZBC_...) is needed here`);
      return value;
    }
    case "address_list":
      for (const a of splitList(value)) { try { parseAccount(a); } catch (e) { throw usage(`invalid ${p.name} entry ${a}: ${(e as Error).message}`); } }
      return value;
    case "split_list":   // the shares are read when the body is built; a node's name is refused here
      for (const it of splitList(value)) if (isNodeName(it)) throw usage(`invalid ${p.name} entry ${it}: ${NODE_NAME}`);
      return value;
    case "key": case "key32":
      try { parseKey32(value); } catch (e) { throw usage(`invalid ${p.name}: ${(e as Error).message}`); }
      return value;
    case "int64": case "uint64": case "uint32": case "uint8": {
      const n = parseInteger(value, p.kind, p.name);
      // No number is negative (cli-contract.md 7): the minus is refused, so -0 too. An id may have one: 8 bytes of a hash read
      // with a sign, kind int64 and no `min`.
      if (value.startsWith("-") && (p.kind !== "int64" || (p.min ?? -1) >= 0)) throw usage(`${p.name} must not be negative, got: ${value}`);
      if ((p.min !== undefined && n < BigInt(p.min)) || (p.max !== undefined && n > BigInt(p.max)))
        throw usage(p.max === undefined ? `${p.name} must be at least ${p.min}` : `${p.name} must be between ${p.min ?? 0} and ${p.max}`);
      if (p.not_zero && n === 0n) throw usage(`${p.name} must not be 0`);
      return value;
    }
    case "hex32":
      if (!isHex(value, 64)) throw usage(`${p.name} must be 64 hex characters (32 bytes)`);
      return value;
    case "hexbytes":
      if (!isHex(value)) throw usage(`${p.name} must be hex`);
      return value;
    default:
      return value;
  }
}

/** The entries of a comma separated list. A line end is no space of a list: the entry is refused with it. */
export function splitList(s: string): string[] {
  return s.split(",").map((x) => stripOf(x, " \t")).filter((x) => x.length > 0);
}

export interface BodyContext {
  /** The signing key pair (for `sender_address`). */
  sender: KeyPair;
  /** Bytes of `file` parameters, by parameter name. */
  files?: Record<string, Uint8Array>;
  /** Values produced by custom hooks, by field name. */
  computed?: Record<string, Uint8Array>;
}

function conditionHolds(when: string, params: Record<string, string>): boolean {
  const m = /^(\w+) != (0|'')$/.exec(when);
  if (!m) throw new Error("unsupported condition " + when);
  const v = params[m[1]] ?? "";
  return m[2] === "0" ? BigInt(v || "0") !== 0n : v !== "";
}

/** Serialise one body field. */
// Split policy (type 54): shares are basis points, 1 = 0.01%. Integer arithmetic only — never a
// float — so 29.5 is exactly 2950 here, in every other port, and in the C++ reference.
export const SPLIT_POLICY_MAX_RECIPIENTS = 10;
export const SPLIT_POLICY_SCALE = 10000;

export function percentToBasisPoints(pct: string, src = "share"): number {
  const dot = pct.indexOf(".");
  const intPart = dot < 0 ? pct : pct.slice(0, dot);
  let frac = dot < 0 ? "" : pct.slice(dot + 1);
  if (frac.length > 2) throw usage(`${src}: share ${shown(pct)} takes at most two decimals`);
  while (frac.length < 2) frac += "0";
  const digits = (intPart || "0") + frac;
  if (!digitsOnly(digits)) throw usage(`${src}: share ${shown(pct)} is not a number`);
  const n = digits.length > 12 ? SPLIT_POLICY_SCALE + 1 : Number(digits);
  if (n < 1 || n > SPLIT_POLICY_SCALE) throw usage(`${src}: share ${shown(pct)} must be between 0.01 and 100`);
  return n;
}

export function encodeField(f: FieldDef, params: Record<string, string>, ctx: BodyContext): Uint8Array {
  const w = new ByteWriter();
  if (ctx.computed && f.name in ctx.computed) return ctx.computed[f.name];
  let value = params[f.from] ?? "";
  if (f.when_zero && (value === "" || BigInt(value) <= 0n)) value = params[f.when_zero] ?? "0";
  switch (f.encoding) {
    case "u8": return w.u8(Number(parseInteger(value, "uint8", f.name))).finish();
    case "u16le": {
      const n = parseInteger(value, "uint32", f.name);
      if (n > 65535n) throw usage(`${f.name} must be between 0 and 65535`);   // refused, never cut
      return w.u16(Number(n)).finish();
    }
    case "u32le": return w.u32(Number(parseInteger(value, "uint32", f.name))).finish();
    case "u64le": return w.i64(parseInteger(value, "int64", f.name)).finish();
    case "hex": {
      const b = hexToBytes(value);
      if (f.size !== undefined && b.length !== f.size) throw usage(`${f.from} must be ${f.size} bytes (${2 * f.size} hex)`);
      return b;
    }
    case "hex16": case "str16": {   // a length of two bytes: more is refused, never cut (commands.md 1)
      const b = f.encoding === "hex16" ? hexToBytes(value) : utf8(value);
      if (b.length > 65535) throw usage(`${f.from} is longer than 65535 bytes`);
      return w.u16(b.length).bytes(b).finish();
    }
    case "bytes32": {
      const b = ctx.files && f.from in ctx.files ? ctx.files[f.from] : hexToBytes(value);
      return w.u32(b.length).bytes(b).finish();
    }
    case "str8": {
      const b = utf8(value);
      if (b.length > 255) throw usage(`${f.from} is longer than 255 bytes`);
      return w.u8(b.length).bytes(b).finish();
    }
    case "str32": { const b = utf8(value); return w.u32(b.length).bytes(b).finish(); }
    case "address": return parseAccount(value, "", f.from).bytes;
    case "address32": { const a = parseAccount(value, "", f.from).bytes; return w.u32(a.length).bytes(a).finish(); }
    case "address8": { const a = parseAccount(value, "", f.from).bytes; return w.u8(a.length).bytes(a).finish(); }
    case "address_list": { for (const a of splitList(value)) w.bytes(parseAccount(a).bytes); return w.finish(); }
    case "address_list8": {
      const items = splitList(value);
      if (items.length > 255) throw usage(`${f.from}: at most 255 entries`);
      w.u8(items.length);
      for (const a of items) w.bytes(parseAccount(a).bytes);
      return w.finish();
    }
    case "split_list8": {
      let items = splitList(value);
      if (items.length === 1 && (items[0] === "clear" || items[0] === "none")) items = [];
      if (items.length > SPLIT_POLICY_MAX_RECIPIENTS) throw usage(`${f.from}: at most ${SPLIT_POLICY_MAX_RECIPIENTS} recipients`);
      w.u8(items.length);
      let total = 0;
      for (const it of items) {
        const eq = it.indexOf("=");
        if (eq < 0) throw usage(`${f.from}: ${shown(it)} is not ADDRESS=PERCENT`);
        const bp = percentToBasisPoints(stripOf(it.slice(eq + 1), " \t"), f.from);
        total += bp;
        const a = parseAccount(stripOf(it.slice(0, eq), " \t")).bytes;
        w.u8(a.length).bytes(a).u16(bp);
      }
      if (total > SPLIT_POLICY_SCALE) throw usage(`${f.from}: shares add up to more than 100%`);
      return w.finish();
    }
    case "sender_address": return ctx.sender.accountBytes;
    case "pubkey_of_key": {
      if (!isHex(value, 64)) throw usage(`${f.from} must be 64 hex characters (a 32-byte private key)`);
      return keyPairFromSeed(value).publicKey;
    }
    case "key32": return parseKey32(value);
    case "literal": return hexToBytes(f.value ?? "");
    case "custom": throw new Error(`field ${f.name} of ${f.from} needs a custom hook`);
    default: throw new Error("unknown encoding " + f.encoding);
  }
}

/** The whole body of a non-custom transaction (custom hooks may pre-fill `ctx.computed`). */
export function buildBody(def: TxDef, params: Record<string, string>, ctx: BodyContext): Uint8Array {
  const w = new ByteWriter();
  for (const f of def.body) {
    if (f.when && !conditionHolds(f.when, params)) continue;
    w.bytes(encodeField(f, params, ctx));
  }
  return w.finish();
}
