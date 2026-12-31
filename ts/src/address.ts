// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/** Account addresses: the ZBC_/ZBQ_/ZNK_/ZBS_ text form and every recipient form of spec/addresses.md. */
import { keccak256, sha3_256 } from "./crypto/sha3.js";
import { base32Decode, base32Encode } from "./util/base32.js";
import { base58CheckDecode, base58Decode, RIPPLE_ALPHABET } from "./util/base58.js";
import { bech32DecodePlain, bech32EncodePlain, segwitDecode } from "./util/bech32.js";
import { ss58Decode } from "./util/ss58.js";
import { ByteWriter, bytesToHex, concat, hexToBytes, utf8 } from "./util/bytes.js";
import { stripOf, withoutSpace } from "./util/text.js";

export const AccountType = {
  ZooBC: 0, Bitcoin: 1, Empty: 2, EstoniaEID: 3, Ethereum: 4, BitcoinP2PKH: 5, BitcoinP2SH: 6, BitcoinP2WPKH: 7,
  BitcoinP2WSH: 8, BitcoinTaproot: 9, DataSet: 10, Solana: 11, Polkadot: 12, Cardano: 13, Ripple: 14, Tron: 15, Tezos: 16,
  /** A node's own account on a chain with typed node keys (node-key.ts). */
  Node: 17,
  /** An account that signs with Ed25519 and ML-DSA-44 (addresses.md 2a); these tools pay it, and do not sign for it. */
  Quantum: 18,
} as const;

const TYPE_NAMES: Record<number, string> = {
  0: "ZooBC", 1: "Bitcoin", 3: "Estonia eID", 4: "Ethereum", 5: "Bitcoin P2PKH", 6: "Bitcoin P2SH", 7: "Bitcoin P2WPKH",
  8: "Bitcoin P2WSH", 9: "Bitcoin Taproot", 10: "DataSet", 11: "Solana", 12: "Polkadot", 13: "Cardano", 14: "Ripple", 15: "Tron", 16: "Tezos", 17: "Node", 18: "Quantum",
};
export function accountTypeName(t: number): string { return TYPE_NAMES[t] ?? `type ${t}`; }
/** The chain each account type is written in: a --chain btc/ada/xrp/trx/xtz reading must agree with it. */
const CHAIN_OF_TYPE: Record<number, string> = {
  0: "zbc", 18: "zbc", 10: "zbs", 1: "btc", 5: "btc", 6: "btc", 7: "btc", 8: "btc", 9: "btc", 4: "eth", 11: "sol", 12: "dot", 13: "ada", 14: "xrp", 15: "trx", 16: "xtz",
};
const CHAIN_NAMES: Record<string, string> = { btc: "Bitcoin", ada: "Cardano", xrp: "Ripple", trx: "Tron", xtz: "Tezos" };

/** Payload length by account type, as the node parses an envelope. */
export function payloadLength(t: number): number {
  switch (t) {
    case 1: case 5: case 6: case 7: case 14: case 15: case 16: case 4: return 20;
    case 13: return 28;
    default: return 32;
  }
}

/** SHA3-256(payload ‖ prefix)[0..3]; of a ZBQ_ text the four type bytes 12000000 come first (addresses.md 2a). */
function zbcChecksum(payload: Uint8Array, prefix: string): Uint8Array {
  return sha3_256(concat(prefix === "ZBQ" ? typedAddress(AccountType.Quantum, payload) : payload, utf8(prefix))).slice(0, 3);
}

/** `PREFIX_` + base32(payload ‖ checksum) in seven groups of eight. */
export function encodeZbcAddress(payload: Uint8Array, prefix = "ZBC"): string {
  if (payload.length !== 32) throw new Error("address payload must be 32 bytes");
  if (prefix.length !== 3) throw new Error("prefix must be 3 characters");
  const check = zbcChecksum(payload, prefix);
  const b32 = base32Encode(concat(payload, check));
  let out = prefix;
  for (let i = 0; i < 7; i++) out += "_" + b32.slice(8 * i, 8 * i + 8);
  return out;
}

/** The 59 significant characters of a ZooBC address: separators (_ -) and whitespace dropped, upper case (addresses.md 2). */
export function zbcSignificant(text: string): string {
  return withoutSpace(text).replace(/[-_]/g, "").toUpperCase();
}

/** (upper-case prefix, 32-byte payload) of a ZooBC address in any spelling, or null. */
export function decodeZbcAddress(text: string): { prefix: string; payload: Uint8Array } | null {
  const norm = zbcSignificant(text);
  if (norm.length < 3) return null;
  const prefix = norm.slice(0, 3);
  const body = norm.slice(3);
  if (body.length !== 56) return null;
  let raw: Uint8Array;
  try { raw = base32Decode(body); } catch { return null; }
  if (raw.length !== 35) return null;
  const payload = raw.slice(0, 32);
  const check = zbcChecksum(payload, prefix);
  if (check[0] !== raw[32] || check[1] !== raw[33] || check[2] !== raw[34]) return null;
  return { prefix, payload };
}

export function isZbcAddress(text: string, prefix?: string): boolean {
  const d = decodeZbcAddress(text);
  return d !== null && (prefix === undefined || d.prefix === prefix.toUpperCase());
}

/** A recipient as the envelope carries it: typed bytes, the type and a display string. */
export interface ParsedAddress {
  type: number;
  /** 4-byte little-endian type followed by the payload. */
  bytes: Uint8Array;
  payload: Uint8Array;
  /** The recipient_type the tools print: the account type's name. */
  typeName: string;
  display: string;
  /** How the text was read, when that is not obvious (a Cardano base address). */
  note?: string;
}
function typed(type: number, payload: Uint8Array, display: string, note?: string): ParsedAddress {
  const p: ParsedAddress = { type, payload, bytes: typedAddress(type, payload), typeName: accountTypeName(type), display };
  if (note) p.note = note;
  return p;
}
export function typedAddress(type: number, payload: Uint8Array): Uint8Array {
  return new ByteWriter().u32(type).bytes(payload).finish();
}

export type Chain = "zbc" | "btc" | "eth" | "sol" | "dot" | "ada" | "xrp" | "trx" | "xtz" | "zbs";
const CHAINS: Record<string, Chain> = {
  zbc: "zbc", zoobc: "zbc", btc: "btc", bitcoin: "btc", eth: "eth", ethereum: "eth", evm: "eth", sol: "sol", solana: "sol",
  dot: "dot", polkadot: "dot", substrate: "dot", ada: "ada", cardano: "ada", xrp: "xrp", ripple: "xrp", trx: "trx", tron: "trx",
  xtz: "xtz", tezos: "xtz", zbs: "zbs", dataset: "zbs",
};
/** The chain a `--chain` name stands for, or null: a name that is no chain's is no hint at all. */
export function chainOf(name: string): Chain | null {
  const n = name.toLowerCase();
  return Object.prototype.hasOwnProperty.call(CHAINS, n) ? CHAINS[n] : null;
}

/** n hex characters and nothing else: 63 characters and a line end are no 64 hex. */
function hexN(s: string, n: number): boolean {
  return s.length === n && /^[0-9a-fA-F]*$/.test(s);
}
const has0x = (a: string): boolean => a.startsWith("0x") || a.startsWith("0X");

function zbcForm(a: string): ParsedAddress {
  const d = decodeZbcAddress(a);
  if (!d) throw new Error("invalid ZooBC address checksum");
  return typed(d.prefix === "ZBS" ? AccountType.DataSet : d.prefix === "ZBQ" ? AccountType.Quantum : AccountType.ZooBC, d.payload, a);
}

/** addresses.md 3, step 5: the reading the chain named asks for, or detection. */
function parseHinted(a: string, hint: Chain | null): ParsedAddress {
  if (a === "") throw new Error("empty address");
  if (hint === "eth") {
    const h = a.length > 2 && has0x(a) ? a.slice(2) : a;
    if (!hexN(h, 40)) throw new Error("not a 20-byte Ethereum address");
    return typed(AccountType.Ethereum, hexToBytes(h), a);
  }
  if (hint === "sol") {
    const d = base58Decode(a);
    if (!d || d.length !== 32) throw new Error("not a 32-byte Solana address");
    return typed(AccountType.Solana, d, a);
  }
  if (hint === "dot") {
    const ss = ss58Decode(a);
    if (!ss) throw new Error("not a valid SS58 address");
    return typed(AccountType.Polkadot, ss.accountId, a);
  }
  if (hint === "zbc" || hint === "zbs") return zbcForm(a);
  // btc, ada, xrp, trx, xtz: detection reads the address; the hint is a check, never a reading
  const p = parseAuto(a);
  if (hint && CHAIN_OF_TYPE[p.type] !== hint) throw new Error(`not a ${CHAIN_NAMES[hint]} address: it reads as ${accountTypeName(p.type)}`);
  return p;
}

/** Shape only: PREFIX then a separator, or the bare form: 59 significant characters, ZBC/ZBQ/ZBS prefix, base32 body. */
function looksZbc(a: string): boolean {
  if (a.length > 4 && (a[3] === "_" || a[3] === "-")) return true;
  const n = zbcSignificant(a);
  return n.length === 59 && (n.startsWith("ZBC") || n.startsWith("ZBQ") || n.startsWith("ZBS")) && /^[A-Z2-7]+$/.test(n.slice(3));
}

function bech32Bitcoin(a: string): ParsedAddress {
  const d = segwitDecode(a);
  if (!d) throw new Error("invalid Bitcoin bech32 address");
  if (d.version === 0 && d.program.length === 20) return typed(AccountType.BitcoinP2WPKH, d.program, a);
  if (d.version === 0 && d.program.length === 32) return typed(AccountType.BitcoinP2WSH, d.program, a);
  if (d.version === 1 && d.program.length === 32) return typed(AccountType.BitcoinTaproot, d.program, a);
  throw new Error("unsupported Bitcoin witness program");
}

function base58Bitcoin(a: string): ParsedAddress | null {
  const raw = base58Decode(a);
  if (raw && raw.length === 25) {
    const body = base58CheckDecode(a);
    if (body && body.length === 21) {
      if (body[0] === 0x00) return typed(AccountType.BitcoinP2PKH, body.slice(1), a);
      if (body[0] === 0x05) return typed(AccountType.BitcoinP2SH, body.slice(1), a);
    }
  }
  return null;
}

/** The main network's enterprise address (addr1v...) of a 28-byte payment key hash. */
export function cardanoEnterprise(keyHash: Uint8Array): string {
  return bech32EncodePlain("addr", concat(Uint8Array.of(0x61), keyHash));
}

function cardano(a: string): ParsedAddress {
  const d = bech32DecodePlain(a);
  if (!d || d.hrp !== "addr" || d.bytes.length === 0) throw new Error("invalid Cardano address (a typo or a wrong checksum)");
  const raw = d.bytes, kind = raw[0] >> 4, network = raw[0] & 0x0f;
  if (network !== 1) throw new Error(`a Cardano address of another network than the main network (network id ${network})`);
  if (kind === 6 && raw.length === 29) return typed(AccountType.Cardano, raw.slice(1, 29), a);
  if ((kind === 0 || kind === 2) && raw.length === 57) {
    // a base address (payment key + stake part) is the account of its payment key, written as its enterprise address
    const shown = cardanoEnterprise(raw.slice(1, 29));
    return typed(AccountType.Cardano, raw.slice(1, 29), shown, `${a} is read as the account ${shown} (the enterprise address of its payment key)`);
  }
  if (kind === 1 || kind === 3) throw new Error("a Cardano base address whose payment part is a script: no key signs for it");
  if (kind === 4) throw new Error("a Cardano pointer address: give the base (addr1q…) or enterprise (addr1v…) address of the payment key");
  if (kind === 5) throw new Error("a Cardano pointer address of a script: no key signs for it");
  if (kind === 7) throw new Error("a Cardano enterprise address of a script: no key signs for it");
  if (kind === 14 || kind === 15) throw new Error("a Cardano reward (stake) address: it holds no payment key, so it names no account");
  throw new Error("invalid Cardano address (a header or a length no Cardano address has)");
}

const ONE_CASE = "read as a Solana key only with the chain named (--chain solana): a Solana key is written in upper and lower case letters, " +
  "and this text is in one case (but for at most one letter), as a mistyped Bitcoin bech32 address is";

/**
 * Detection (addresses.md 3, step 6). A text that begins like one form's address and is refused as it goes on to the
 * forms below that carry a checksum; the forms without one (Solana, 64 hex) are never tried for such a text.
 */
function parseAuto(a: string): ParsedAddress {
  const refusal: string[] = [];
  const attempt = (read: () => ParsedAddress): ParsedAddress | null => {
    try { return read(); } catch (e) { refusal.push((e as Error).message); return null; }
  };
  if (a.length === 42 && has0x(a) && hexN(a.slice(2), 40)) return typed(AccountType.Ethereum, hexToBytes(a.slice(2)), a);
  if (looksZbc(a)) return zbcForm(a);
  if (/^(bc1|tb1|bcrt1)/i.test(a)) { const p = attempt(() => bech32Bitcoin(a)); if (p) return p; }
  if ((a[0] === "1" || a[0] === "3") && a.length >= 26 && a.length <= 35) {
    const p = base58Bitcoin(a);
    if (p) return p;
  }
  const low = a.slice(0, 11).toLowerCase();
  const decided = a.length > 5 && (a.startsWith("addr1") || a.startsWith("ADDR1"));
  let cardanoNote = "";
  if (low.startsWith("addr_test1")) cardanoNote = "a Cardano testnet address: the account is the main network's addr1… address of the same key";
  else if (low.startsWith("stake1") || low.startsWith("stake_test1")) cardanoNote = "a Cardano reward (stake) address: it holds no payment key, so it names no account";
  else if (!decided && a.length > 5 && low.startsWith("addr1")) cardanoNote = "invalid Cardano address (a typo or a wrong checksum)";
  if (decided) { const p = attempt(() => cardano(a)); if (p) return p; }
  if (a[0] === "T" && a.length === 34) {
    const body = base58CheckDecode(a);
    if (body && body.length === 21 && body[0] === 0x41) return typed(AccountType.Tron, body.slice(1), a);
    refusal.push("invalid Tron address");
  }
  if (a[0] === "r" && a.length >= 25 && a.length <= 35) {
    const body = base58CheckDecode(a, RIPPLE_ALPHABET);
    if (body && body.length === 21 && body[0] === 0x00) return typed(AccountType.Ripple, body.slice(1), a);
    refusal.push("invalid Ripple address");
  }
  if (a.startsWith("tz1")) {
    const body = base58CheckDecode(a);
    if (body && body.length === 23 && body[0] === 0x06 && body[1] === 0xa1 && body[2] === 0x9f) return typed(AccountType.Tezos, body.slice(3), a);
    refusal.push("invalid Tezos address");
  }
  const ss = ss58Decode(a);
  if (ss && ss.accountId.length === 32) return typed(AccountType.Polkadot, ss.accountId, a);
  if (refusal.length === 0 && a.length >= 32 && a.length <= 44) {
    const d = base58Decode(a);
    if (d && d.length === 32) {
      const lower = (a.match(/[a-z]/g) ?? []).length, upper = (a.match(/[A-Z]/g) ?? []).length;
      if (Math.min(lower, upper) > 1) return typed(AccountType.Solana, d, a);
      refusal.push(ONE_CASE);
    }
  }
  if (refusal.length === 0 && hexN(a, 64)) return typed(AccountType.ZooBC, hexToBytes(a), a);
  if (refusal.length > 0) throw new Error(refusal.join("; "));
  const raw = base58Decode(a);
  if (raw && raw.length > 40 && raw[0] === 0x82 && raw[1] === 0xd8 && raw[2] === 0x18)
    throw new Error("a Cardano Byron (legacy) address: give the Shelley address (addr1…) of the account");
  if (cardanoNote) throw new Error(cardanoNote);
  throw new Error("unrecognised address. Supported: ZooBC (ZBC_/ZBQ_/ZBS_), Bitcoin, Ethereum, Solana, Polkadot, Cardano, Ripple, Tron, Tezos. " +
                  "Use --chain to force one.");
}

/** Whether 40 hex digits are in mixed case and their EIP-55 checksum does not match. One case only carries no checksum. */
export function eip55Fails(digits: string): boolean {
  if (!(/[a-f]/.test(digits) && /[A-F]/.test(digits))) return false;
  const h = bytesToHex(keccak256(utf8(digits.toLowerCase())));
  for (let i = 0; i < digits.length; i++) {
    const c = digits[i];
    if (/[a-fA-F]/.test(c) && (parseInt(h[i], 16) >= 8) !== /[A-F]/.test(c)) return true;
  }
  return false;
}

/**
 * Read an address as spec/addresses.md section 3 says; `chain` names the chain (`--chain`). A node's name (ZNK_) reads as the
 * node's own account, type 17: `parseAccount` refuses it. What is refused is refused: there is no second reading. Throws an
 * Error on anything that is no address.
 */
export function parseAddress(input: string, chain: string = ""): ParsedAddress {
  const a = stripOf(input, " \t\r\n");
  const hint = chain ? chainOf(chain) : null;   // a name that is no chain's is no hint
  const zoobcHint = hint === "zbc" || hint === "zbs";
  if ((hint === null || zoobcHint) && looksZbc(a)) {
    const prefix = zbcSignificant(a).slice(0, 3);
    if (prefix === "ZTX") throw new Error("ZTX_ is a transaction id, not an account");
    if (prefix === "ZBG") throw new Error("ZBG_ is a gateway's machine key, not an account: pay its owner's ZBC_ address");
    if (prefix === "ZBR") throw new Error("ZBR_ is a relay's machine key, not an account: pay its owner's ZBC_ address");
    if (prefix !== "ZBC" && prefix !== "ZBQ" && prefix !== "ZBS" && prefix !== "ZNK")
      throw new Error(`the prefix ${prefix}_ names no account (accounts are ZBC_ and ZBQ_, datasets ZBS_, node keys ZNK_)`);
    if (prefix === "ZNK") {
      const p = parseHinted(a, hint);
      return p.type === AccountType.ZooBC ? typed(AccountType.Node, p.payload, a) : p;
    }
  }
  if (hexN(a, 64)) {
    if (hint === "zbc") return typed(AccountType.ZooBC, hexToBytes(a), a);
    if (hint === null) throw new Error("64 hex characters are a key or a hash, not an address: write the ZBC_ form, or say the chain is ZooBC " +
                                       "to pay the account of that key");
  }
  if ((hint === null || hint === "eth") && a.length === 42 && has0x(a) && hexN(a.slice(2), 40) && eip55Fails(a.slice(2)))
    throw new Error("the Ethereum address is in mixed case, so it carries an EIP-55 checksum, and the checksum does not match: a character is wrong");
  return parseHinted(a, hint);
}

/** Why `parseAccount` refuses a node's name. */
export const NODE_NAME = "this is a node's name, not an account: name its owner's ZBC_ account";
/** The node's own words for the two places of an envelope where a node's account may not stand (addresses.md 3). */
export const NODE_RECEIVES_NOTHING = "a node's own account (type 17) receives nothing: name its owner's account";
export const NODE_APPROVES_NO_ESCROW = "a node's own account (type 17) approves no escrow";
const ROLES: Record<string, string> = {
  recipient: NODE_RECEIVES_NOTHING, new_recipient: NODE_RECEIVES_NOTHING, receiver: NODE_RECEIVES_NOTHING, proposed_sender: NODE_RECEIVES_NOTHING,
  approver: NODE_APPROVES_NO_ESCROW,
};

/** A node's name, or its account, where another account is asked. The text is shown as it is, without anything before it. */
export class NodeAccountError extends Error {
  constructor(message: string) { super(message); this.name = "NodeAccountError"; }
}

/** Whether a text is a node's name (ZNK_...), in any spelling. */
export const isNodeName = (text: string): boolean => zbcSignificant(text).startsWith("ZNK");

/** Whether typed account bytes are a node's own account (type 17). */
export function isNodeAccount(account: Uint8Array): boolean {
  return account.length >= 4 && account[0] === AccountType.Node && account[1] === 0 && account[2] === 0 && account[3] === 0;
}

/**
 * `parseAddress` for text that names an account to pay, to approve or to write into a body: throws on a node's name (ZNK_).
 * `parseAddress` reads such a name as the node's own account (type 17), which receives nothing: the chain refuses a transfer
 * to it (spec/node-keys.md 5, addresses.md 3). `role`: the parameter it is for; a recipient and an escrow approver are refused
 * in the node's own words. NodeAccountError for a node, Error for any other text that is no account.
 */
export function parseAccount(input: string, chain: string = "", role: string = ""): ParsedAddress {
  const words = Object.prototype.hasOwnProperty.call(ROLES, role) ? ROLES[role] : NODE_NAME;
  if (isNodeName(input)) throw new NodeAccountError(words);
  const p = parseAddress(input, chain);
  if (p.type === AccountType.Node) throw new NodeAccountError(words);
  return p;
}

/** A registry key parameter: 64 hex (optionally 0x) or a ZNK_/ZBG_/ZBR_ text address; 32 bytes. An account's address is none. */
export function parseKey32(input: string): Uint8Array {
  if (input.length === 66 && input[3] === "_") {
    const prefix = input.slice(0, 3).toUpperCase();   // an account's address is no registry key
    if (!["ZNK", "ZBG", "ZBR"].includes(prefix)) throw new Error(`a registry key is a ZNK_, ZBG_ or ZBR_ address or 64 hex characters, not a ${prefix}_ address`);
    const d = decodeZbcAddress(input);
    if (!d) throw new Error("invalid address checksum");
    return d.payload;
  }
  const h = has0x(input) ? input.slice(2) : input;
  if (!hexN(h, 64)) throw new Error("key must be a 64-hex string or a ZNK_/ZBG_/ZBR_ address");
  return hexToBytes(h);
}
