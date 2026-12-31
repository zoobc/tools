// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/**
 * Typed node keys: the layout of a chain that has them (spec/node-keys.md). A chain with bare node keys
 * names a node by its Ed25519 public key; everything outside this module keeps that layout. ML-DSA-44 keys are data
 * here: their type, length, hash, name and account, and the bodies built from a typed key and a proof made elsewhere.
 * This package does not sign with them.
 */
import { sha3_256 } from "./crypto/sha3.js";
import { publicKeyFromSeed, sign, verify } from "./crypto/ed25519.js";
import { AccountType, encodeZbcAddress, isNodeName, parseKey32, typedAddress } from "./address.js";
import { ExitCode, ToolError, usage } from "./errors.js";
import { base64Decode, base64Encode } from "./util/base64.js";
import { KeyPair } from "./keys.js";
import { TxDef } from "./spec.js";
import { ByteWriter, bytesToHex, concat, hexToBytes, isHex, utf8 } from "./util/bytes.js";
import { strip } from "./util/text.js";

export const NodeKeyType = { ed25519: 1, mlDsa44: 2 } as const;
const KINDS: Record<number, { word: string; length: number; signature: number }> =
  { 1: { word: "ed25519", length: 32, signature: 65 }, 2: { word: "ml-dsa-44", length: 1312, signature: 2421 } };   // signature: typed, its type byte included
export const NODE_PROOF_WORD = "ZBCNODE1:";
/** How many blocks a proof of ownership stays good after the block it names. */
export const NODE_PROOF_LIFE_BLOCKS = 720;
const NODE_KEY_HASH_TAG = utf8("ZBC-NODE-KEY-V1");
export const NODE_OWNER_DOMAIN = "ZBC-NODE-OWNER-V1";
export const NODE_DUTY_DOMAIN = "ZBC-DUTY-V1";
/** The commands a node's own account may send; the first three only a node may send on a chain with typed node keys. */
export const DUTY_COMMANDS: readonly string[] = ["fee-vote-commit", "fee-vote-reveal", "governance-vote", "queue-attendance", "attest-event"];
/** The one a node's own account pays a fee for (a queued node's comes from its stake). */
export const PAID_BY_THE_NODE: readonly string[] = ["queue-attendance"];
export const NODE_ONLY_COMMANDS: readonly string[] = DUTY_COMMANDS.slice(0, 4);
export const NODE_KEY_COMMANDS: readonly string[] = ["register-node", "update-node", "remove-node", "claim-node"];

/** A node's public key with its type. */
export interface NodeKey {
  type: number;
  /** `ed25519` or `ml-dsa-44`. */
  typeName: string;
  key: Uint8Array;
  /** Type byte ‖ key: what a registration carries. */
  typed: Uint8Array;
  /** SHA3-256("ZBC-NODE-KEY-V1" ‖ typed key): what names the node on the chain. */
  hash: Uint8Array;
  /** The node's `ZNK_` text, over the key hash. */
  name: string;
  /** The node's own account: type 17 ‖ key hash (36 bytes). It sends duties and receives nothing. */
  accountBytes: Uint8Array;
  id: bigint;
}

/** Read type byte ‖ key, as bytes or hex; throws on an unknown type or a length that is not the type's. */
export function nodeKeyFromTyped(typedKey: Uint8Array | string): NodeKey {
  if (typeof typedKey === "string" && !isHex(typedKey)) throw new Error("a typed node key must be hex");
  const typed = typeof typedKey === "string" ? hexToBytes(typedKey) : typedKey;
  if (typed.length === 0) throw new Error("empty node key");
  const type = typed[0], kind = KINDS[type];
  if (!kind) throw new Error(`unknown node key type ${type}`);
  if (typed.length !== 1 + kind.length) throw new Error(`a node key of type ${kind.word} has ${kind.length} bytes, got ${typed.length - 1}`);
  const hash = sha3_256(concat(NODE_KEY_HASH_TAG, typed));
  let id = 0n;
  for (let i = 7; i >= 0; i--) id = (id << 8n) | BigInt(hash[i]);
  return { type, typeName: kind.word, key: typed.slice(1), typed, hash, name: encodeZbcAddress(hash, "ZNK"), accountBytes: typedAddress(AccountType.Node, hash),
           id: id & 0x7fffffffffffffffn };
}

/** A typed Ed25519 signature: 01 ‖ Ed25519(seed, domain ‖ 00 ‖ message). */
export function nodeSign(domain: string, message: Uint8Array, seed: Uint8Array): Uint8Array {
  return concat(Uint8Array.of(NodeKeyType.ed25519), sign(concat(utf8(domain), Uint8Array.of(0), message), seed));
}

/** A node's Ed25519 key pair on a chain with typed node keys; as the sender of a transaction it is the node's own account. */
export interface NodeKeyPair extends KeyPair { nodeKey: NodeKey }

/** Whether a key text is meant as a typed node key, well written or not: it begins with a type word and a colon. */
export function isNodeKeyText(text: string): boolean {
  return /^(ed25519|ml-dsa-44):/i.test(text);
}

/** From `ed25519:<64 hex>`. The text is a secret: no error repeats it. */
export function nodeKeyPair(text: string): NodeKeyPair {
  if (text.startsWith("ml-dsa-44:")) throw new Error("ML-DSA-44 node keys are data only here: this tool does not sign with them");
  if (!text.startsWith("ed25519:") || !isHex(text.slice(8), 64)) throw new Error("a node's key must be written ed25519:<64 hex characters>");
  const seed = hexToBytes(text.slice(8));
  if (seed.every((b) => b === 0)) throw new Error("a node's key cannot be zero");
  const publicKey = publicKeyFromSeed(seed);
  const nodeKey = nodeKeyFromTyped(concat(Uint8Array.of(NodeKeyType.ed25519), publicKey));
  return { seed, publicKey, address: nodeKey.name, nodeAddress: nodeKey.name, accountBytes: nodeKey.accountBytes, nodeKey,
           signDigest: (digest) => nodeSign(NODE_DUTY_DOMAIN, digest, seed) };
}

/** What a node's key signs, under ZBC-NODE-OWNER-V1, to be owned by an account. */
export function ownershipMessage(ownerAccount: Uint8Array, block: { hash: Uint8Array; height: number }): Uint8Array {
  if (block.hash.length !== 32) throw new Error("block hash must be 32 bytes");
  return new ByteWriter().bytes(ownerAccount).bytes(block.hash).u32(block.height).finish();
}
export function typedProofOfOwnership(ownerAccount: Uint8Array, node: NodeKeyPair, block: { hash: Uint8Array; height: number }): Uint8Array {
  const msg = ownershipMessage(ownerAccount, block);
  return concat(msg, nodeSign(NODE_OWNER_DOMAIN, msg, node.seed));
}

function hash32(h: Uint8Array): Uint8Array {
  if (h.length !== 32) throw new Error("a node's key hash must be 32 bytes");
  return h;
}
export function registerNodeBody(node: NodeKey, ownerAccount: Uint8Array, lockedBalance: bigint | number, proof: Uint8Array): Uint8Array {
  return new ByteWriter().bytes(node.typed).bytes(ownerAccount).i64(lockedBalance).bytes(proof).finish();
}
/** `newKey` changes the node's key; the proof is then the new key's. */
export function updateNodeBody(currentKeyHash: Uint8Array, lockedBalance: bigint | number, proof: Uint8Array, newKey?: NodeKey): Uint8Array {
  return new ByteWriter().bytes(hash32(currentKeyHash)).i64(lockedBalance).bytes(newKey ? newKey.typed : Uint8Array.of(0)).bytes(proof).finish();
}
export function removeNodeBody(keyHash: Uint8Array): Uint8Array { return hash32(keyHash).slice(); }
export function claimNodeBody(keyHash: Uint8Array, proof: Uint8Array): Uint8Array { return concat(hash32(keyHash), proof); }

/** A proof line read (spec/node-keys.md 8): the node's typed key and the proof of ownership it made. Nothing secret. */
export interface NodeProof {
  key: NodeKey;
  message: Uint8Array;
  /** Typed: its type byte first. */
  signature: Uint8Array;
  /** What a body carries: message ‖ typed signature. */
  proof: Uint8Array;
  blockHeight: number;
  /** Whether `checkNodeProof` verifies the signature: an Ed25519 one. An ML-DSA-44 one is for the C++ tools and the chain. */
  verifiedHere: boolean;
}
export const isNodeProofText = (text: string): boolean => strip(text).startsWith(NODE_PROOF_WORD);

/** The proof line of a typed key and its proof of ownership (message ‖ typed signature). */
export function writeNodeProof(key: NodeKey, proof: Uint8Array): string {
  const b = concat(key.typed, proof);
  return NODE_PROOF_WORD + base64Encode(concat(b, sha3_256(b).slice(0, 4)));
}

/** Read a proof line. The signature inside is not checked here: `checkNodeProof` does that. */
export function readNodeProof(line: string): NodeProof {
  const damaged = "the node's proof is damaged: copy the whole line again";
  const text = strip(line);
  if (!text.startsWith(NODE_PROOF_WORD)) throw new Error("this is not a node's proof: it begins with " + NODE_PROOF_WORD);
  const all = base64Decode(text.slice(NODE_PROOF_WORD.length));
  if (!all || all.length < 5) throw new Error(damaged);
  const b = all.slice(0, all.length - 4);
  if (bytesToHex(sha3_256(b).slice(0, 4)) !== bytesToHex(all.slice(all.length - 4))) throw new Error(damaged);
  const kind = KINDS[b[0]];
  if (!kind) throw new Error("the node's proof names a key type this program does not know");
  const keySize = 1 + kind.length;
  if (b.length <= keySize + kind.signature) throw new Error("the node's proof is too short for its key type");
  const message = b.slice(keySize, b.length - kind.signature), signature = b.slice(b.length - kind.signature);
  const m = message.length;
  const blockHeight = (message[m - 4] | (message[m - 3] << 8) | (message[m - 2] << 16) | (message[m - 1] << 24)) >>> 0;
  return { key: nodeKeyFromTyped(b.slice(0, keySize)), message, signature, proof: concat(message, signature), blockHeight, verifiedHere: b[0] === NodeKeyType.ed25519 };
}

/**
 * Refuse a proof that is not good for `account`, the typed account that signs the transaction. Usage error: made for another
 * account, or too old for a chain at `tipHeight` (absent = not asked). Exit 10: the signature is not the key's. An ML-DSA-44
 * signature is not verified here (this package does not hold that algorithm): the chain judges it.
 */
export function checkNodeProof(p: NodeProof, account: Uint8Array, tipHeight?: number | null): void {
  if (p.message.length !== account.length + 36 || bytesToHex(p.message.slice(0, account.length)) !== bytesToHex(account))
    throw usage("this proof was made for another account than the one that signs here: make it again on the node for this account");
  let good = p.signature[0] === p.key.type;
  if (good && p.key.type === NodeKeyType.ed25519) good = verify(concat(utf8(NODE_OWNER_DOMAIN), Uint8Array.of(0), p.message), p.signature.slice(1), p.key.key);
  if (!good) throw new ToolError(ExitCode.verify_failed, "the proof's signature is not the node key's: make it again on the node");
  if (tipHeight !== undefined && tipHeight !== null && tipHeight + 1 > p.blockHeight + NODE_PROOF_LIFE_BLOCKS)
    throw usage(`this proof names block ${p.blockHeight} and the chain is at ${tipHeight}: it is too old (${NODE_PROOF_LIFE_BLOCKS} blocks at most); make it again on the node`);
}

/** What stands in a node's place on the command line: its key (`pair`), its proof line (`proof`) or its name alone. */
export interface NodeArg { hash: Uint8Array; name: string; key?: NodeKey; pair?: NodeKeyPair; proof?: NodeProof }

/** Read `ed25519:<64 hex>`, a proof line, or (where nothing has to be proven) a `ZNK_` name. No error repeats the text. */
export function nodeArg(text: string, nameWillDo = false): NodeArg {
  if (isNodeProofText(text)) {
    const proof = readNodeProof(text);
    return { hash: proof.key.hash, name: proof.key.name, key: proof.key, proof };
  }
  if (isNodeName(text)) {
    if (!nameWillDo) throw new Error("a node's name proves nothing: give the node's proof line or its key");
    let hash: Uint8Array;
    try { hash = parseKey32(text); } catch { throw new Error("not a valid ZNK_ name"); }
    return { hash, name: encodeZbcAddress(hash, "ZNK") };
  }
  const pair = nodeKeyPair(text);
  return { hash: pair.nodeKey.hash, name: pair.nodeKey.name, key: pair.nodeKey, pair };
}

/** Whether a node argument asks for the layout with typed node keys: a typed key or a proof line. */
export const isTypedNodeText = (text: string): boolean => isNodeKeyText(text) || isNodeProofText(text);

/** Whether the parameters of a registration command ask for the layout with typed node keys (spec/node-keys.md 7). */
export function typedNodeLayout(command: string, params: Record<string, string>): boolean {
  if (!NODE_KEY_COMMANDS.includes(command)) return false;
  const node = params.node_privkey ?? "";
  return isTypedNodeText(node) || isNodeName(node) || (command === "update-node" && (params.new_node_privkey ?? "") !== "");
}

/** Whether a proof of ownership is made here, from the latest block. A proof line names its own block. */
export function needsReferenceBlock(def: TxDef, params: Record<string, string>): boolean {
  if (!def.needs_node || !typedNodeLayout(def.command, params)) return def.needs_node;
  if (def.command === "claim-node") return true;   // the notice names the block after the latest
  const proving = def.command === "update-node" && params.new_node_privkey ? params.new_node_privkey : params.node_privkey ?? "";
  return !isNodeProofText(proving);
}

function readArg(text: string, field: string, nameWillDo: boolean): NodeArg {
  try { return nodeArg(text, nameWillDo); } catch (e) { throw usage(`${field}: ${(e as Error).message}`); }
}
/** The node a registration command names and, in a key change, its new key. */
function nodeArgs(command: string, params: Record<string, string>): { node: NodeArg; next?: NodeArg } {
  const newText = command === "update-node" ? params.new_node_privkey ?? "" : "";
  const node = readArg(params.node_privkey ?? "", "node_privkey", command === "remove-node" || newText !== "");
  if (!newText) return { node };
  const next = readArg(newText, "new_node_privkey", false);
  if (bytesToHex(next.hash) === bytesToHex(node.hash)) throw usage("new_node_privkey is the node's present key: nothing to change");
  return { node, next };
}

/** Before anything is asked of a node: refuse node arguments that cannot be right, and a proof line that is not this sender's. */
export function checkNodeArgs(def: TxDef, params: Record<string, string>, sender: KeyPair): void {
  if (!typedNodeLayout(def.command, params)) return;
  const { node, next } = nodeArgs(def.command, params);
  const proving = next ?? node;
  if (def.command !== "remove-node" && proving.proof) checkNodeProof(proving.proof, sender.accountBytes);
}

export const KEY_CHANGE_NOTE = "The change takes effect node_key_change_delay_blocks after its block (GET /api/v1/blockchain/fee-params); until then the node " +
  "works with its old key. The replaced key can never be used again.";

/**
 * Which node keys a chain has (spec/node-keys.md 6): true = typed, false = bare, null = not known. `info` is the node/info
 * reply, `feeParams` the fee-params reply (null or absent = not read). No version number decides.
 */
export function typedNodeKeys(info: Record<string, unknown>, feeParams?: unknown): boolean | null {
  if (typeof info.node_key_type === "string" && info.node_key_type !== "") return true;
  if (typeof feeParams !== "object" || feeParams === null || Array.isArray(feeParams)) return null;
  return "node_key_change_delay_blocks" in feeParams;
}

/** Whether a command signs for a node or names it in its body, so that it has to learn which node keys the chain has. */
export const isNodeCommand = (command: string): boolean => NODE_KEY_COMMANDS.includes(command) || DUTY_COMMANDS.includes(command);

/** Refuse (usage error) parameters that cannot be right for a chain whose layout is known (spec/node-keys.md 7). */
export function checkLayout(def: TxDef, params: Record<string, string>, typed: boolean | null | undefined): void {
  if (typed === null || typed === undefined) return;
  if (!typed) {
    if (def.params.some((p) => p.kind === "privkey" && !p.list && isTypedNodeText(params[p.name] ?? "")))
      throw usage("this chain has bare node keys: give the node's key as 64 hex characters, without a type word");
    if (def.command === "update-node" && (params.new_node_privkey ?? "") !== "") throw usage("this chain has bare node keys: a node's key cannot be changed there");
    return;
  }
  const node = params.node_privkey ?? "";
  if ((NODE_KEY_COMMANDS.includes(def.command) && !(isTypedNodeText(node) || isNodeName(node))) || (NODE_ONLY_COMMANDS.includes(def.command) && !isNodeKeyText(params[def.sender_key] ?? "")))
    throw usage("this chain has typed node keys: give the node's key as ed25519:<64 hex characters>");
}

/** message ‖ typed signature: made here with the node's key at the latest block, or the one of its proof line, checked. */
function ownershipProof(a: NodeArg, sender: KeyPair, block?: { hash: Uint8Array; height: number }): Uint8Array {
  if (a.proof) { checkNodeProof(a.proof, sender.accountBytes, block?.height); return a.proof.proof; }
  if (!block) throw new Error("proof of ownership needs the latest block");
  return typedProofOfOwnership(sender.accountBytes, a.pair!, block);
}

/** The fields of the registration bodies on a chain with typed node keys (spec/node-keys.md 4, 8 and 9); returns extra output fields. */
export function typedNodeFields(command: string, params: Record<string, string>, sender: KeyPair, computed: Record<string, Uint8Array>, block?: { hash: Uint8Array; height: number }): Record<string, unknown> {
  const { node, next } = nodeArgs(command, params);
  computed.node_public_key = command === "register-node" ? node.key!.typed : node.hash;
  const extra: Record<string, unknown> = { node_znk: node.name };
  if (node.key) { extra.node_key_type = node.key.typeName; extra.node_key_hash = bytesToHex(node.hash); }
  if (command === "remove-node") return extra;
  extra.owner_zbc = sender.address;
  if (next) {   // a key change: the new key proves itself, the present one is only named
    computed.proof_of_ownership = concat(next.key!.typed, ownershipProof(next, sender, block));
    Object.assign(extra, { new_node_znk: next.name, new_node_key_type: next.key!.typeName, new_node_key_hash: bytesToHex(next.hash), key_change: KEY_CHANGE_NOTE });
    if (next.proof) extra.proof_verified = next.proof.verifiedHere;
    return extra;
  }
  const proof = ownershipProof(node, sender, block);
  // an update says before the proof whether it changes the key: 00 = it does not
  computed.proof_of_ownership = command === "update-node" ? concat(Uint8Array.of(0), proof) : proof;
  if (node.proof) extra.proof_verified = node.proof.verifiedHere;
  return extra;
}
