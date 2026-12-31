// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
/**
 * The hand-written parts the descriptions mark `computed` or `custom` (spec/transactions/README.md):
 * proof of ownership, the fee-vote and heartbeat signatures, the store-file piece count, the
 * multisig body and the settle-app vouchers. Everything else is data-driven (body.ts).
 */
import { sha3_256 } from "./crypto/sha3.js";
import { sign, verify } from "./crypto/ed25519.js";
import { keyPairFromSeed, KeyPair } from "./keys.js";
import { encodeZbcAddress, parseAccount } from "./address.js";
import { ExitCode, ToolError, usage } from "./errors.js";
import { typedNodeFields, typedNodeLayout } from "./node-key.js";
import { SigningContext, unsignedBytes, TransactionType } from "./transaction.js";
import { ByteWriter, bytesToHex, concat, hexToBytes, isHex, utf8 } from "./util/bytes.js";
import { encodeField, parseInteger, splitList, BodyContext } from "./body.js";
import { TxDef } from "./spec.js";

export interface CustomInput {
  def: TxDef;
  params: Record<string, string>;
  sender: KeyPair;
  ctx: SigningContext;
  /** The envelope timestamp (a multisig inner transaction shares it). */
  timestamp: bigint | number;
  /** The reference block for a proof of ownership, fetched by the caller when `needs_node`. */
  referenceBlock?: { hash: Uint8Array; height: number };
}

/**
 * Proof of ownership: owner address (36) ‖ block hash (32) ‖ height u32le, signed by the NODE key
 * (spec/signing.md 6): the node consents to being owned by that account, and the chain verifies the
 * signature with the node's public key (rule poown_required, node 0.5.6). Until 2026-10-19 this
 * signed with the owner key; the chain never checked the bytes, so it passed.
 */
export function proofOfOwnership(owner: KeyPair, node: KeyPair, block: { hash: Uint8Array; height: number }): Uint8Array {
  const msg = new ByteWriter().bytes(owner.accountBytes).bytes(block.hash).u32(block.height).finish();
  return concat(msg, sign(msg, node.seed));
}

export const NODE_CLAIM_DELAY_BLOCKS = 40320;

/** A whole number with a comma between each three digits: 40,320. */
const withCommas = (n: number | bigint): string => n.toString().replace(/\B(?=(\d{3})+(?!\d))/g, ",");

/**
 * The recipient and message of a claim-node transaction: the node's registered owner and the notice it is sent.
 * `registry` is the reply of `GET /api/v1/nodes`, `claimer` the claiming account (36 typed bytes), `delayBlocks` the chain's
 * wait (node_claim_delay_blocks of GET /api/v1/blockchain/fee-params; 40320 when the node does not say). The recipient is the
 * owner account the registry lists for the node key. When the claimer is someone else, the message is "Claim on your node
 * <node key hex>. It executes D blocks after the block that carries this claim, unless you remove the node with your owner
 * key." with D written 40,320; the owner's own claim carries none. On a chain with typed node keys pass the node's key hash.
 * Throws when the node key is not in the registry, has no owner, or the reply cannot be read.
 */
export function claimNotice(registry: unknown, nodePublicKey: Uint8Array, claimer: Uint8Array, delayBlocks: number | bigint = NODE_CLAIM_DELAY_BLOCKS): { recipient: Uint8Array; message: string } {
  if (typeof registry !== "object" || registry === null || Array.isArray(registry)) throw new Error("Cannot read the registered node owner: the reply is not a JSON object");
  const nodes = (registry as Record<string, unknown>).nodes || [];
  if (!Array.isArray(nodes)) throw new Error("Cannot read the registered node owner: nodes is not a list");
  const wanted = bytesToHex(nodePublicKey);
  for (const node of nodes) {
    if (typeof node !== "object" || node === null || Array.isArray(node)) throw new Error("Cannot read the registered node owner: a node is not a JSON object");
    const n = node as Record<string, unknown>;
    if ((n.node_public_key ?? "") !== wanted) continue;
    const owner = n.account_address ?? "";
    if (typeof owner !== "string" || !isHex(owner)) throw new Error("Cannot read the registered node owner: account_address is not hex");
    const recipient = hexToBytes(owner);
    if (bytesToHex(recipient) === bytesToHex(claimer)) return { recipient, message: "" };
    if (recipient.length === 0) throw new Error("The registered node has no owner account");
    return { recipient, message: `Claim on your node ${wanted}. It executes ${withCommas(delayBlocks)} blocks after the block that carries this claim, unless you remove the node with your owner key.` };
  }
  throw new Error("The node key is not in the node's registry");
}

export const REGISTRY_KEY_PROOF: Record<string, { what: string; tag: string }> = {
  "register-gateway": { what: "gateway", tag: "ZBC-REGISTER-GATEWAY" }, "register-relay": { what: "relay", tag: "ZBC-REGISTER-RELAY" } };

/** What the registered key signs in a RegisterGateway or RegisterRelay: tag ‖ genesis hash ‖ sender account ‖ the body before the proof. */
export function registryKeyProofMessage(tag: string, genesisHash: Uint8Array, senderAccount: Uint8Array, body: Uint8Array): Uint8Array {
  if (genesisHash.length !== 32) throw new Error("the key proof binds the chain's genesis hash (32 bytes)");
  return concat(utf8(tag), genesisHash, senderAccount, body);
}

/** The 64 bytes a RegisterGateway or RegisterRelay body ends with: signed here by the registered key, or given and checked. */
function registryKeyProof(input: CustomInput, body: BodyContext): Uint8Array {
  const { def, params, sender, ctx } = input, { what, tag } = REGISTRY_KEY_PROOF[def.command];
  const keyText = params[what + "_privkey"] ?? "", given = params.key_proof ?? "";
  if ((keyText !== "") === (given !== ""))
    throw usage(`the ${what} key signs its registration (rule registry_key_proof_of_possession): give ${what}_privkey or the key_proof it made, one of the two`);
  if (ctx.version !== 2 || ctx.genesisHash.length !== 32) throw usage(`the ${what} key's proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1`);
  const before = concat(...def.body.filter((f) => f.name !== "key_proof").map((f) => encodeField(f, params, body)));
  const message = registryKeyProofMessage(tag, ctx.genesisHash, sender.accountBytes, before), registered = before.slice(0, 32);
  if (keyText !== "") {
    if (!isHex(keyText, 64)) throw usage(`${what}_privkey must be 64 hex characters (a 32-byte private key)`);
    const kp = keyPairFromSeed(keyText);
    if (bytesToHex(kp.publicKey) !== bytesToHex(registered)) throw usage(`${what}_privkey is not the private key of the ${what} key named; nothing was signed`);
    return sign(message, kp.seed);
  }
  if (!isHex(given, 128)) throw usage("key_proof must be the 64-byte proof as 128 hex characters");
  const proof = hexToBytes(given);
  if (!verify(message, proof, registered))
    throw new ToolError(ExitCode.verify_failed, `the key proof was not made by the ${what} key for this registration (this sender, this chain, this key, domain and url); nothing was signed`);
  return proof;
}

/** Fill `ctx.computed` for the fields the generic serialiser cannot produce. Returns extra output fields. */
export function computeFields(input: CustomInput, body: BodyContext): Record<string, unknown> {
  const { def, params, sender } = input;
  const computed: Record<string, Uint8Array> = (body.computed ??= {});
  const extra: Record<string, unknown> = {};
  if (typedNodeLayout(def.command, params)) return typedNodeFields(def.command, params, sender, computed, input.referenceBlock);
  if (def.command in REGISTRY_KEY_PROOF) {
    computed.key_proof = registryKeyProof(input, body);
    extra.key_proof = bytesToHex(computed.key_proof);
    return extra;
  }
  switch (def.command) {
    case "store-file": return storeFile(params, sender, computed);
    case "escrow-request": {
      let expiry = parseInteger(params.expiry || "0", "uint64", "expiry");
      if (expiry === 0n) {   // a number of blocks, from the real clock: the request closes at its own block's height + expiry
        const left = parseInteger(params.timeout, "int64", "timeout") - BigInt(Math.floor(Date.now() / 1000));
        const blocks = ((left > 0n ? left : 0n) + BigInt(SMITHING_PERIOD) - 1n) / BigInt(SMITHING_PERIOD);
        expiry = blocks > 1n ? blocks : 1n;
      }
      computed.expiry = new ByteWriter().i64(expiry).finish();
      return { expiry_blocks: expiry };
    }
    case "register-node": case "update-node": case "claim-node": {
      if (!input.referenceBlock) throw new Error("proof of ownership needs the latest block");
      if (!isHex(params.node_privkey ?? "", 64)) throw usage("node_privkey must be 64 hex characters (32 bytes)");
      const node = keyPairFromSeed(params.node_privkey);
      computed.proof_of_ownership = proofOfOwnership(sender, node, input.referenceBlock);
      extra.node_znk = node.nodeAddress; extra.owner_zbc = sender.address;
      break;
    }
    case "fee-vote-reveal": {
      if (sender.signDigest) { computed.voter_signature = new Uint8Array(); break; }   // a chain with typed node keys: the envelope's signature is the voter's
      const info = new ByteWriter().bytes(hexToBytes(params.recent_block_hash)).u32(Number(parseInteger(params.recent_block_height, "uint32", "recent_block_height")))
        .i64(parseInteger(params.fee_vote, "int64", "fee_vote")).finish();
      const sig = sign(info, sender.seed);
      computed.voter_signature = new ByteWriter().u32(sig.length).bytes(sig).finish();
      break;
    }
    case "gateway-heartbeat": {
      if (!isHex(params.gateway_privkey, 64)) throw usage("gateway_privkey is not a valid key");
      const gw = keyPairFromSeed(params.gateway_privkey);
      const h = parseInteger(params.reference_height, "uint32", "reference_height");
      const hash = hexToBytes(params.reference_block_hash);
      if (hash.length !== 32) throw usage("reference_block_hash must be 32 bytes (64 hex)");
      const msg = new ByteWriter().bytes(gw.publicKey).u32(Number(h)).bytes(hash).finish();
      computed.signature = sign(msg, gw.seed);
      extra.gateway_key = bytesToHex(gw.publicKey); extra.reference_height = h; extra.reference_block_hash = params.reference_block_hash;
      break;
    }
  }
  return extra;
}

export const SMITHING_PERIOD = 15;            // seconds a block
export const STORED_PIECE_SIZE = 1 << 20;     // rule stored_file_size_bound: every piece of a stored file is 1 MiB, the last may be shorter
export const STORE_FILE_MAX_PIECES = 100000;
export const STORE_FILE_MAX_ALLOW = 16;

/** What the upload route returns for a file: SHA3-256(piece_size u32le ‖ total_size u64le ‖ the piece ids). */
export function storedFileManifestRoot(pieceSize: number, totalSize: bigint | number, pieceIds: Uint8Array): Uint8Array {
  return sha3_256(new ByteWriter().u32(pieceSize).i64(totalSize).bytes(pieceIds).finish());
}

/** The root a StoreFile body carries (rule stored_file_owner_root): the manifest root bound to its owner and its access block. */
export function storedFileOwnerRoot(manifestRoot: Uint8Array, owner: Uint8Array, access: Uint8Array): Uint8Array {
  return sha3_256(new ByteWriter().bytes(utf8("ZBC-STORED-FILE")).bytes(manifestRoot).u8(owner.length).bytes(owner).bytes(access).finish());
}

function storeFile(params: Record<string, string>, sender: KeyPair, computed: Record<string, Uint8Array>): Record<string, unknown> {
  const pieces = hexToBytes(params.piece_ids ?? "");
  if (pieces.length === 0 || pieces.length % 32 !== 0) throw usage("piece_ids must be a nonzero multiple of 32 bytes");
  const count = pieces.length / 32;
  const pieceSize = parseInteger(params.piece_size, "uint32", "piece_size");
  const total = parseInteger(params.total_size, "int64", "total_size");
  const piece = BigInt(STORED_PIECE_SIZE);
  if (pieceSize !== piece) throw usage(`piece_size must be ${STORED_PIECE_SIZE} (1 MiB): the chain refuses another piece size (rule stored_file_size_bound)`);
  if (count > STORE_FILE_MAX_PIECES) throw usage(`too many pieces: at most ${STORE_FILE_MAX_PIECES}`);
  if (!(BigInt(count - 1) * piece < total && total <= BigInt(count) * piece))
    throw usage(`total_size does not fit ${count} pieces of 1 MiB: it must be above ${(count - 1) * STORED_PIECE_SIZE} and at most ${count * STORED_PIECE_SIZE} bytes (rule stored_file_size_bound)`);
  const isPrivate = Object.prototype.hasOwnProperty.call(params, "--private");
  const allowText = Object.prototype.hasOwnProperty.call(params, "--allow") ? params["--allow"] : null;
  const access = new ByteWriter();
  let allow: string[] = [];
  if (isPrivate || allowText !== null) {
    allow = splitList(allowText ?? "");
    if (allowText !== null && allow.length === 0) throw usage("--allow needs at least one account");
    if (allow.length > STORE_FILE_MAX_ALLOW) throw usage(`--allow takes at most ${STORE_FILE_MAX_ALLOW} accounts`);
    access.u8((isPrivate ? 1 : 0) | (allow.length ? 2 : 0));
    if (allow.length) {
      access.u8(allow.length);
      for (const a of allow) {
        let b: Uint8Array;
        try { b = parseAccount(a).bytes; } catch (e) { throw usage(`--allow: ${(e as Error).message}`); }
        access.u8(b.length).bytes(b);
      }
    }
  }
  const accessBytes = access.finish();
  const manifest = storedFileManifestRoot(Number(pieceSize), total, pieces);
  const given = params.file_root;
  if (given !== "auto" && given !== "AUTO") {
    if (!isHex(given, 64)) throw usage("file_root must be 'auto' or the manifest root as 64 hex characters");
    if (given.toLowerCase() !== bytesToHex(manifest)) throw usage(`file_root is not the manifest root of these pieces (${bytesToHex(manifest)}): nothing was signed`);
  }
  const root = storedFileOwnerRoot(manifest, sender.accountBytes, accessBytes);
  computed.file_root = root; computed.piece_count = new ByteWriter().u32(count).finish(); computed.access = accessBytes;
  const extra: Record<string, unknown> = { file_root: bytesToHex(root), manifest_root: bytesToHex(manifest), root_form: "owner-bound (rule stored_file_owner_root)", piece_count: count };
  if (isPrivate) extra.access = "private";
  if (allow.length) extra.allow = allow;
  return extra;
}

/** What a participant of a multisig signs (rule multisig_participant_tag): bound to the chain and to the multisig account. */
export function multisigParticipantDigest(genesisHash: Uint8Array, multisigAddr: Uint8Array, inner: Uint8Array): Uint8Array {
  if (genesisHash.length !== 32) throw new Error("a participant's signature binds the chain's genesis hash (32 bytes)");
  return sha3_256(concat(utf8("ZBC-MSIG"), genesisHash, multisigAddr, inner));
}

/** Whole-body builders for the two fully custom types. */
export function customBody(input: CustomInput): { body: Uint8Array; extra: Record<string, unknown> } {
  switch (input.def.command) {
    case "multisig": return multisigBody(input);
    case "app-settle": return settleBody(input);
    default: throw new Error("no custom body for " + input.def.command);
  }
}

/** SHA3-256(min u32le ‖ nonce u64le ‖ count u32le ‖ sorted participant addresses). */
export function multisigAddress(participants: Uint8Array[], nonce: bigint, minSignatures: number): Uint8Array {
  const sorted = participants.slice().sort(compareBytes);
  const w = new ByteWriter().u32(minSignatures).i64(nonce).u32(sorted.length);
  for (const a of sorted) w.bytes(a);
  return sha3_256(w.finish());
}
function compareBytes(a: Uint8Array, b: Uint8Array): number {
  const n = Math.min(a.length, b.length);
  for (let i = 0; i < n; i++) if (a[i] !== b[i]) return a[i] - b[i];
  return a.length - b.length;
}

function multisigBody(input: CustomInput): { body: Uint8Array; extra: Record<string, unknown> } {
  const p = input.params;
  if (input.ctx.version !== 2)
    throw usage("a multisig participant signature is bound to one chain (rule multisig_participant_tag): name the chain (--genesis <hex>, or a node), not v1");
  const participants = splitList(p.participants).map((a) => parseAccount(a).bytes);
  if (participants.length === 0) throw usage("Need at least one participant");
  const minSigs = Number(parseInteger(p.min_signatures, "uint32", "min_signatures"));
  const nonce = parseInteger(p.nonce || "0", "int64", "nonce");
  const signers = splitList(p.signer_privkeys);
  if (signers.length === 0) throw usage("Need at least one signer key");
  const recipient = parseAccount(p.recipient, "", "recipient");
  const amount = parseInteger(p.amount, "int64", "amount");
  const innerFee = parseInteger(p.inner_fee || "10000000", "int64", "inner_fee");
  const msAddr = multisigAddress(participants, nonce, minSigs);
  const innerSender = new ByteWriter().u32(0).bytes(msAddr).finish();
  const inner = unsignedBytes({ type: TransactionType.SendZBC, timestamp: input.timestamp, sender: innerSender, recipient: recipient.bytes,
                                fee: innerFee, body: new ByteWriter().i64(amount).finish() });
  const innerHash = sha3_256(inner);
  const innerDigest = multisigParticipantDigest(input.ctx.genesisHash, msAddr, inner);
  const sigs: [string, Uint8Array][] = [];
  for (const sk of signers) {
    if (!isHex(sk, 64)) throw usage("Invalid signer key");
    const kp = keyPairFromSeed(sk);
    sigs.push([bytesToHex(kp.accountBytes), sign(innerDigest, kp.seed)]);
  }
  sigs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : 0));   // the node keeps them in a map ordered by address hex
  const w = new ByteWriter().u32(1).u32(minSigs).i64(nonce).u32(participants.length);
  for (const a of participants) w.bytes(a);
  w.u32(inner.length).bytes(inner).u32(1).bytes(innerHash).u32(sigs.length);
  for (const [addrHex, sig] of sigs) w.bytes(hexToBytes(addrHex)).u32(sig.length).bytes(sig);
  const extra = { multisig_address: bytesToHex(msAddr), multisig_zbc_address: encodeZbcAddress(msAddr), min_signatures: minSigs,
                  inner_tx_hash: bytesToHex(innerHash), inner_fee: innerFee, inner_timestamp: BigInt(input.timestamp), digest_form: "participant",
                  participant_digest: bytesToHex(innerDigest), fund_hint: "send ZBC to multisig_zbc_address before the signatures complete, else the inner tx stays in mempool" };
  return { body: w.finish(), extra };
}

function settleBody(input: CustomInput): { body: Uint8Array; extra: Record<string, unknown> } {
  const p = input.params;
  const appId = parseInteger(p.app_id, "int64", "app_id");
  if (!isHex(p.p0_privkey, 64) || !isHex(p.p1_privkey, 64)) throw usage("seat keys must be 64 hex");
  const seats = [keyPairFromSeed(p.p0_privkey), keyPairFromSeed(p.p1_privkey)];
  const turn = Number(parseInteger(p.opening_turn || "0", "uint8", "opening_turn"));
  if (turn !== 0 && turn !== 1) throw usage("opening_turn must be 0 or 1");
  const cells = splitList(p.moves).map((c) => Number(parseInteger(c, "uint8", "move")));
  if (cells.length === 0) throw usage("no moves given");
  const state = new Uint8Array(9);
  const entries: Uint8Array[] = [];
  cells.forEach((cell, k) => {
    const seat = (turn + k) % 2;
    if (cell < 0 || cell > 8 || state[cell] !== 0) throw usage(`illegal move at seq ${k + 1}`);
    const move = new Uint8Array([cell]);
    const digest = sha3_256(new ByteWriter().i64(appId).u32(k + 1).bytes(sha3_256(state)).bytes(move).finish());
    const sig = sign(digest, seats[seat].seed);
    entries.push(new ByteWriter().u8(seat).u16(move.length).bytes(move).bytes(sig).finish());
    state[cell] = seat + 1;
  });
  const w = new ByteWriter().i64(appId).u32(cells.length).u32(cells.length);
  for (const e of entries) w.bytes(e);
  return { body: w.finish(), extra: { app_id: appId, opening_turn: turn, final_seq: cells.length } };
}
