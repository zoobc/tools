<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# Signing

What a ZooBC tool signs, how it hashes, and how a signature is verified. Written from the C++
reference (`cpp/libzbc/src/util/transaction_util.cpp`, `cpp/cmd/tx_common.h`) and checked
against `vectors/`.

## 1. Keys

- Ed25519. A **private key** as the tools use it is the 32-byte seed, written as 64 hex characters.
  The 64-byte libsodium secret key is derived from it (`crypto_sign_seed_keypair`) and never shown.
- The **public key** is 32 bytes. It is also the account's identity on the chain: an account
  address is the public key with a 4-byte type prefix (`addresses.md`).
- `zbc-key-gen` prints `public_key` and `private_key` (the seed) as hex. `zbc-account-from-key`
  derives the public key and the `ZBC_` address from a seed; `zbc-node-from-key` the `ZNK_` address.
- HD wallets (`zbc-wallet-gen`): BIP-39 mnemonic → 64-byte seed
  (PBKDF2-HMAC-SHA512, salt `"mnemonic" + passphrase`, 2048 rounds), then SLIP-10 for Ed25519
  (master key from `HMAC-SHA512(key="ed25519 seed", seed)`, hardened children only) along
  `m/44'/883'/<account>'`. The 32-byte SLIP-10 private key of that node is the account's seed.

### 1a. Verifying an Ed25519 signature

Wherever a tool verifies a signature (a message, a proof line, a key proof) it refuses what libsodium
and so the node refuse. Besides the equation itself:

- `S`, the second half of the signature, is below the group order `2^252 + 27742317777372353535851937790883648493`;
- the public key and `R`, the first half of the signature, are each a canonical encoding of a point:
  the `y`, the 255 low bits, is below `2^255 - 19`. For `R` a verifier may hold this rule in either of
  two ways: test `y` when it decodes `R`, or never decode `R` at all, work out `S*B - k*A`, encode it and
  compare those 32 bytes with the 32 bytes of `R` (libsodium does that: an encoding it works out is
  canonical, so an `R` that is not can never equal it). What does NOT hold the rule: decoding `R` with
  `y` reduced and comparing points;
- neither the public key nor `R`, the first half of the signature, is a point of **small order**. With
  such a key one signature (`R` of small order, `S` = 0) holds for every message. The 32 bytes are
  compared with the list below **with the sign bit, the top bit of the last byte, left out**: clear
  that bit in the key (and in `R`), clear it in each entry, and compare. So ten encodings are refused,
  not eight;
- a point whose `x` is 0 written with the sign bit set is no point: refused when it is decoded. There
  are two, `0100..0080` (`y` = 1) and `ecff..ffff` (`y` = `2^255 - 20`). The rule before this one
  refuses them already; this one keeps a decoder from reading them as the identity and as the point of
  order 2 wherever else it is used. A decoder that works out `x` and then negates it when its low bit
  is not the sign bit makes 0 into `2^255 - 19` and never sees the fault: test `x` = 0 before the
  negation.

The ten encodings (hex, as the 32 bytes stand in a key or a signature), each point without and with
the sign bit:

    0100000000000000000000000000000000000000000000000000000000000000
    0100000000000000000000000000000000000000000000000000000000000080
    ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f
    ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff
    0000000000000000000000000000000000000000000000000000000000000000
    0000000000000000000000000000000000000000000000000000000000000080
    26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05
    26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85
    c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a
    c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa

libsodium keeps the same table as five entries with the sign bit left out, and in it two encodings
that are not canonical (`edff..ff7f` and `eeff..ff7f`, `y` written as `2^255 - 19` and `2^255 - 18`:
the points with `y` = 0 and `y` = 1 once reduced), which the second rule refuses, for the key and for
`R` alike. They are not among the ten, so a verifier that leaves the second rule out for `R` takes
them: under a key of mixed order (a key of the signer's own making, `a*B` plus a point of order 4) the
signature `R` = `edff..ff7f`, `S` = `k*a` fits the equation for one message in four. It forges nothing
under another's key; it is a signature this library must refuse because the node does. A language whose
library verifies by the plain equation makes this comparison first, before it decodes anything; one
that binds libsodium has nothing to add. A comparison of all 32 bytes with eight encodings is not
enough: `0100..0080` passes it, many decoders read it as the identity, and then the signature
`0100..0080` followed by 32 zero bytes holds under that key for every message. Vectors:
`small_order_points` (the ten) and four lines of `proof_checks` in `vectors/node-keys.json`, one of
them a proof line under the key `0100..0080` and one a proof line whose `R` is `edff..ff7f` under a key
of mixed order (it has a `cli` case too).

## 2. The transaction envelope

Every transaction is serialised to one byte string, little-endian throughout:

| # | Field | Size | Content |
|---|-------|------|---------|
| 1 | transaction_type | 4 | uint32 LE, the type code (`transactions/`) |
| 2 | version | 1 | `0x01` |
| 3 | timestamp | 8 | int64 LE, Unix seconds |
| 4 | sender | 4 + n | account type int32 LE, then the key or address bytes (36 bytes for a ZBC account) |
| 5 | recipient | 4 + n | same encoding; `02 00 00 00` alone (type 2, "empty") when the transaction has no recipient |
| 6 | fee | 8 | int64 LE, atomic units |
| 7 | body_length | 4 | uint32 LE |
| 8 | body | body_length | the type's body (`transactions/`) |
| 9 | escrow | var | `02 00 00 00` when there is no escrow, else the escrow block (section 3) |
| 10 | message_length | 4 | uint32 LE, 0 when there is no message |
| 11 | message | message_length | raw bytes; a plain message is the UTF-8 text, an encrypted one the sealed bytes |

Fields 1–11 are the **unsigned bytes** (`unsigned_bytes` in `--offline` output). The
**transaction bytes** are the unsigned bytes followed by the signature; the **transaction hash**,
the transaction's identity everywhere (API, explorer, escrow approvals), is

    transaction_hash = SHA3-256(unsigned_bytes ‖ signature)

The **transaction id** some bodies carry (`LiquidPaymentStop`, `FundLongevity`, `CloseLongevity`)
is the first 8 bytes of the transaction hash read as an int64 LE, so it is often negative.

## 3. The escrow block

Present in the envelope when the transfer is escrowed (`--escrow-*` options):

| Field | Size | Content |
|-------|------|---------|
| approver | 4 + 32 | the approver's account address with type prefix |
| commission | 8 | int64 LE, atomic units paid to the approver |
| timeout | 8 | int64 LE, absolute Unix time in seconds after which the escrow expires |
| instruction_length | 4 | uint32 LE |
| instruction | var | UTF-8 text, may be empty |
| multi_party | 1 | `0x00`; `0x01` when the transfer funds an escrow request (`fund-escrow-request`) |

With `multi_party = 0x01` the block goes on with a 4-byte co-signer signature length, the signature and the escrow request's id (int64 LE).
The tools write no co-signer signature: `01 ‖ 00000000 ‖ u64le(escrow_request_id)`.

## 4. The signing digest

Since node v0.4.0 (**signing version 2**, every live chain) the signer signs

    digest = SHA3-256("ZBC-TX" ‖ genesis_block_hash ‖ unsigned_bytes)

where `"ZBC-TX"` is the 6 ASCII bytes `5a 42 43 2d 54 58` and `genesis_block_hash` is the 32-byte
hash of block 0 of the chain the transaction is for. A signature is therefore valid on exactly one
chain. The tools learn the hash from `GET /api/v1/node/info` (`genesis_hash`, 64 hex characters, with
`signing_version` an integer of 2 or more: `api.md` 1), or take it from `--genesis <hex>` /
`ZOOBC_GENESIS_HASH` without asking.

**Signing version 1** (chains that predate v0.4.0) is

    digest = SHA3-256(unsigned_bytes)

and is selected with `--genesis v1`, and with nothing else. A tool never guesses: with no `--genesis`
and no reachable node it fails with exit 3 rather than sign an unbound digest, and so it does when
the node answers and names no chain: no `signing_version`, version 1, a version that is no JSON
integer, or no genesis hash of 64 hex characters (`api.md` 1 has the words). No answer of a node makes
a tool sign version 1.

The signature is `Ed25519(seed, digest)`, 64 bytes, detached. It goes into the envelope as
field 12 and into the submit payload as `signature` (hex).

## 5. Message signing (`ZBC-MSG-v1`)

Off-chain proof of control of an address, no node involved:

    digest    = SHA3-256("ZBC-MSG" ‖ message_bytes)
    signature = Ed25519(seed, digest)

`"ZBC-MSG"` is the 7 ASCII bytes `5a 42 43 2d 4d 53 47`. The message is the UTF-8 text, or raw
bytes with `--hex`. Verification needs only the signer's `ZBC_` address (the public key) and the
64-byte signature; `verify-message` exits 0 when it verifies and 10 when it does not. Because the
prefixes differ, a message signature can never be replayed as a transaction signature, a
proof-of-ownership or a multisig participant signature, and vice versa.

### 5a. `ZBC-MSG-v2` (chain-bound, node 0.5.6, owner decision 2026-10-19)

    digest    = SHA3-256("ZBC-MSG-v2" ‖ genesis_hash (32) ‖ message_bytes)
    signature = Ed25519(seed, digest)

`"ZBC-MSG-v2"` is the 10 ASCII bytes `5a 42 43 2d 4d 53 47 2d 76 32`; `genesis_hash` is the chain's
genesis block hash (the same 32 bytes the transaction digest binds, section 4). A message signed for
devnet therefore never verifies on testnet or mainnet. `sign-message` needs the genesis (`--genesis
<hex>` or a node); `verify-message` tries v2 first and accepts a v1 signature **only until
2026-12-01T00:00:00Z** (unix 1796083200); after that v1 is refused. New signatures are always v2.
Vectors: `vectors/messages.json`, entries with `"scheme": "ZBC-MSG-v2"` carry `genesis_hash`.

## 6. Proof of ownership (node registration)

`NodeRegistration`, `NodeRegistrationUpdate` and `ClaimNodeRegistration` carry a proof that the
owner account controls the node: the **node key** signs (the node consents to being owned by that
account; the chain verifies with the node's public key), over the plain bytes (no tag, no genesis)

    message = owner_address (36) ‖ recent_block_hash (32) ‖ recent_block_height (4, uint32 LE)

and the proof is `message ‖ signature` (136 bytes). The reference block is fetched from
`GET /api/v1/blocks/latest`, so these three commands need a node even with `--genesis`.

**Correction 2026-10-19.** This section used to say the owner key signs, and the C++ tools did sign
with the owner key; the chain never checked the bytes, so it passed. Node 0.5.6 (rule
`poown_required`) verifies the signature with the node's public key, so a proof signed by the owner
key is refused. Every port must sign with the node key.

Chains with typed node keys use typed keys and a typed signature under a domain:
`node-keys.md` 3.

## 7. Other signatures inside bodies

- **MultiSignature**: each participant signs the participant digest,
  `SHA3-256("ZBC-MSIG" ‖ genesis_block_hash (32) ‖ multisig address (32) ‖ inner unsigned transaction)`
  (rule multisig_participant_tag): bound to the chain and to the multisig account, and never the
  transaction digest of section 4, so the signature cannot be used as a transaction signature. The
  chain's genesis hash is needed, so signing version 1 has no multisig. The inner transaction's
  SHA3-256 (bare, no tag) is the key the chain collects signatures under. Participant signatures are keyed by the signer's 36-byte account
  address in hex.
- **FeeVoteReveal**: `voter_signature` is the sender's Ed25519 signature over the 44 FeeVoteInfo
  bytes (`recent_block_hash` 32 ‖ `recent_block_height` 4 ‖ `fee_vote` 8), no tag. Absent on a chain
  with typed node keys (`node-keys.md` 4).
- **GatewayHeartbeat**: the gateway key signs `gateway_key (32) ‖ height (4) ‖ block_hash (32)`.
- **SettleApp**: each move voucher is the seat key's signature over
  `SHA3-256(app_id (8) ‖ seq (4) ‖ SHA3-256(state_before) ‖ move_bytes)`.

## 8. Sealed messages (`ZBE1`, `--encrypt`)

`--encrypt` seals `--message` so that only the recipient can read it. The recipient must be a
ZooBC account (its 32-byte Ed25519 public key is in the typed address); with any other recipient
`--encrypt` is a usage error. The sealed bytes replace the plaintext in field 11 of the envelope
and in the payload's `message_hex`; the signature covers the sealed bytes; the tool's own output
still prints the plaintext as `message`. The construction is libsodium's anonymous sealed box
(`crypto_box_seal`) over the recipient's key converted to Curve25519, behind a 4-byte marker:

    recipient_pk_x = ed25519_to_x25519(recipient public key)      birational map u = (1 + y) / (1 - y) mod 2^255 - 19
    recipient_sk_x = clamp(SHA-512(seed)[0..32])                  what the recipient opens with
    e_sk           = 32 random bytes;  e_pk = X25519(e_sk, 9)     one ephemeral key per message
    nonce          = BLAKE2b-24(e_pk ‖ recipient_pk_x)            unkeyed, 24-byte output
    k              = HSalsa20(X25519(e_sk, recipient_pk_x), 0^16) crypto_box key derivation
    box            = XSalsa20-Poly1305(k, nonce, plaintext)       tag (16) ‖ ciphertext (crypto_box_easy layout)
    message_field  = "ZBE1" ‖ e_pk (32) ‖ box

`"ZBE1"` is the 4 ASCII bytes `5a 42 45 31`. The field is 52 bytes longer than the plaintext.
Nothing in it identifies the sender. XSalsa20-Poly1305 is NaCl's `crypto_secretbox`: the
subkey is `HSalsa20(k, nonce[0..16])`, the Salsa20 stream runs with that subkey and
`nonce[16..24]`, its first 32 bytes are the one-time Poly1305 key, the rest is XORed with the
plaintext, and the tag authenticates the ciphertext. To read a message the recipient converts
its own key pair the same way and opens the box: `decrypt-message <recipient_privkey>
<message_hex>`. A field without the marker is not a sealed message (exit 2); a box the key
does not open, or that was altered or cut short, fails authentication (exit 10). The ephemeral
key is random, so two seals of the same text differ: the vectors fix it to check the
construction byte for byte, and record fields sealed by the C++ tool that every implementation
must open.

## 9. Signature lengths by sender account type

The node reads a fixed signature length after the message, by the sender's account type: 64 for
ZooBC (type 0), Estonia eID (3) and Polkadot (12); 65 for Ethereum (4); 98 for Tezos (16) and
Cardano (13); Bitcoin types (1, 5–9) take the rest of the bytes. A node's own account (17, chains
with typed node keys) carries a typed signature: 65 or 2421 bytes by its type byte
(`node-keys.md` 5). The tools sign as a ZooBC account, or as a node's; the other types exist for wallets that hold a foreign key and are outside this specification.
