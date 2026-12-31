<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# Node keys

Two layouts exist, and a chain keeps the one it started with:

| | Chains with bare node keys | Chains with typed node keys |
|---|---|---|
| A node's key | an Ed25519 key, 32 bytes | a **typed key**: Ed25519 or ML-DSA-44 |
| What names the node in bodies, rows and `ZNK_` text | the public key | the **key hash** |
| Account a node sends from | type 0 with the node's key | type 17, the node's own account |
| Selected in these tools by | a node key given as 64 hex (as always) | a node key given as `ed25519:<64 hex>` |

The first column is what the other documents describe and stays the default. This document is the
second column. The vectors are in `vectors/node-keys.json`.

## 1. Typed key, key hash, name

    typed_key    = type (1 byte) ‖ key
    key_hash     = SHA3-256("ZBC-NODE-KEY-V1" ‖ typed_key)
    node_id      = the first 8 bytes of key_hash as uint64 LE, top bit cleared
    name         = the ZNK_ text (addresses.md 2) of key_hash
    node_account = 11 00 00 00 ‖ key_hash                          account type 17, 36 bytes

| Type | Key | Key bytes | Signature bytes |
|------|-----|-----------|-----------------|
| 1 | Ed25519 | 32 | 64 |
| 2 | ML-DSA-44 (FIPS 204) | 1312 | 2420 |

`"ZBC-NODE-KEY-V1"` is 15 ASCII bytes, no terminator. A type byte other than 1 or 2, or a length
that is not the type's, is refused. The bytes of the key are not checked further here.

The same 32-byte Ed25519 key therefore has two `ZNK_` names: of the key itself on a chain with bare
node keys, of its key hash on a chain with typed ones. The text does not say which it is.

**Secret as text**: the type word, a colon, the 32-byte secret (Ed25519 seed; ML-DSA-44 ξ) as 64
hex: `ed25519:<64 hex>`, `ml-dsa-44:<64 hex>`. The word is lower case exactly, the hex in any case;
a secret of 32 zero bytes is refused. Without a word the text is a bare key and is never read as
a typed one.

## 2. Typed signature

    typed_signature = type (1 byte) ‖ signature

Every signature by a node's key names its purpose, the *domain*. For Ed25519 it is a prefix:

    signature = Ed25519(secret, domain ‖ 00 ‖ message)

For ML-DSA-44 the domain is the context string of FIPS 204. Domains used here:
`ZBC-NODE-OWNER-V1` (section 3) and `ZBC-DUTY-V1` (section 5).

## 3. Proof of ownership

    message = owner_account (36 for a ZooBC account) ‖ recent_block_hash (32) ‖ recent_block_height (uint32 LE)
    proof   = message ‖ typed_signature(ZBC-NODE-OWNER-V1, message)

137 bytes with an Ed25519 key and 2493 with an ML-DSA-44 key, for a ZooBC owner. The node's key
signs, as with bare node keys (`signing.md` 6).

## 4. Bodies

| Type | Body on a chain with typed node keys |
|------|------|
| 2 `NodeRegistration` | `typed_key ‖ owner_account ‖ locked_balance (int64 LE) ‖ proof` |
| 258 `NodeRegistrationUpdate` | `key_hash ‖ locked_balance (int64 LE) ‖ 00 ‖ proof`; to change the key: `key_hash ‖ locked_balance ‖ new typed_key ‖ proof by the new key` |
| 514 `NodeRegistrationRemove` | `key_hash` |
| 770 `ClaimNodeRegistration` | `key_hash ‖ proof` |
| 263 `FeeVoteReveal` | the 44 vote bytes alone: no `voter_signature` |
| 46, 47 `RegisterArchival`, `UnregisterArchival` | as with bare node keys, the 32 bytes being the `key_hash` (give the `ZNK_` name) |

In types 258, 514 and 770 `key_hash` is the current key's. The owner's account signs and pays for
types 2, 258, 514 and 770, as with bare node keys. The other bodies of `transactions/` are the same on both.

## 5. The node's own account

A node sends its duties from its account of type 17. The envelope is that of `signing.md` 2, with
these rules:

- sender = `node_account`; the fee is exactly 0, except for `QueueAttendance`; there is no escrow;
- the transaction's signature is the typed signature of the digest of `signing.md` 4 under
  `ZBC-DUTY-V1`, 65 bytes for Ed25519. The typed form, type byte included, is what goes after the
  message, into the transaction hash and into the payload's `signature`;
- only duties are taken from it. Those these tools build: `FeeVoteCommitment` (7), `FeeVoteReveal`
  (263), `AttestEvent` (17), `SetConsensusParam` (51) and `QueueAttendance` (59). An `AttestEvent` may still come from an
  ordinary account, which pays the fee; the others may not;
- `QueueAttendance` (`queue-attendance`) is a queued node's proof that it is online. It pays a fee, out of the node's
  stake: the tools use the default fee, and send a fee that was given. There is no form of it with a bare node key: such a key is a usage error.

**A node's account receives nothing, and a node's name is no account.** Read as an account, a `ZNK_`
text would be one of type 0 (`addresses.md` 3). On a chain with typed node keys nobody has the key of
that account, and what is sent there is lost; the node cannot tell it from an ordinary account. So a
`ZNK_` text is refused wherever an account is asked, on every chain, whether its layout is known or
not. Name the owner's `ZBC_` account.

## 6. API replies

- `GET /api/v1/node/info`: `node_key_type` (`ed25519`, `ml-dsa-44`) and `node_key` are there when
  the node has a key; `node_id` is the key hash.
- `GET /api/v1/nodes`: a row's `node_public_key` is the **key hash**, with `node_key_type` beside
  it. `claim-node` finds the owner by it, and the notice it sends names it.
- `GET /api/v1/blocks/latest`: `block_hash` and `height` as before; nothing else of a block is read
  by these tools.

**Which layout a chain has** is read from what its node answers, never from a version number:

1. `node/info` has `node_key_type`, a text that is not empty (a node writes `ed25519` or `ml-dsa-44`): typed node keys. Not
   there, `null` or an empty text decides nothing: go on with 2.
2. Otherwise `GET /api/v1/blockchain/fee-params` decides. Its member `node_key_change_delay_blocks`
   exists only on a chain with typed node keys. Present means typed, **also when its value is
   `null`** (the node could not read the value and says why in `node_key_change_delay_blocks_error`).
   A reply that was read (HTTP 200, a JSON object) and lacks the member means bare node keys.
3. The reply cannot be read (no answer, another HTTP status, not a JSON object): not known.

`fee-params` is asked only when it matters: for the four registration commands and the duties of
section 7. These commands **never guess**: when the layout is not known they stop before signing,
exit code 3 (`node_unreachable`). `--genesis` signs
for a known chain without asking (section 7).

## 7. The command line

- A node key given as `ed25519:<64 hex>` builds the layout with typed node keys; 64 hex builds the
  one with bare node keys, as always. This holds for `node_privkey` in `register-node`,
  `update-node`, `remove-node` and `claim-node`, and for the signing key of `fee-vote-commit`,
  `fee-vote-reveal`, `governance-vote` and `attest-event`. A typed key anywhere else is a usage error.
- With a typed signing key the fee is 0 unless given, and a fee other than 0 or an escrow is a
  usage error.
- `ml-dsa-44:<64 hex>` is a usage error: the ports do not sign with ML-DSA-44. They read such a key
  as data (type, length, hash, name, account), and build every body of section 4 from the proof
  line of an ML-DSA-44 node (section 8).
- `ZBC_KEY` may hold a typed key. A first argument that begins with `ed25519:` or `ml-dsa-44:`, in
  any case, counts as a private key for the refusal in `cli-contract.md` 1.
- The registration commands add `node_key_type` and `node_key_hash` to their output, and
  `node_znk` is the name of section 1.
- When the chain was asked (no `--genesis`, no `--offline`) and its layout is known (section 6), these are usage
  errors before anything is signed. On a chain with bare node keys: a typed key. On a chain with
  typed node keys: 64 hex as `node_privkey` in the registration commands or as the signing key of the
  duties an ordinary account may not send.
- When the chain was asked and its layout is not known, the registration commands and the duties
  stop before signing (exit 3). With `--genesis` given, or `--offline`, nothing is asked and none of this
  is checked. `ZOOBC_GENESIS_HASH` in the environment is not enough for that: an online run then signs
  for the chain it names, and still asks `node/info` and `fee-params` and checks as above.
- A `ZNK_` text as recipient, escrow approver or any other account is a usage error in every command,
  before any request, with `--genesis` and `--offline` too (`addresses.md` 3). `archival-register` and
  `archival-unregister` name a node, not an account, and take it.
- An ML-DSA-44 node is registered, updated, claimed and removed with its **proof line** (section 8), and a
  node's key is changed with `update-node` (section 9).

## 8. The proof line

A node proves on its own machine that it agrees to an owner, and prints the proof as one line. The
node's installer writes it; `zoobc-node --node-proof <node.conf> --account <owner>` prints it again.
It holds nothing secret, so it may be typed, pasted and sent.

    line  = "ZBCNODE1:" ‖ base64(typed_key ‖ proof ‖ check)
    proof = message ‖ typed_signature                  section 3
    check = the first 4 bytes of SHA3-256(typed_key ‖ proof)

The base64 is the standard alphabet with `=` padding, in one piece: no line break, no space, no other
character, and the bits the last character does not use are zero. Spaces around the whole line are
dropped. A line is refused when it does not begin with `ZBCNODE1:`, when the base64 or the check is
wrong, when the key type is not 1 or 2, or when nothing is left for the message after the key and
the signature of that type.

The four registration commands take the line where `node_privkey` stands, and the layout is then
the one with typed node keys. Before anything is signed:

- the message must begin with the account that signs the transaction and be 36 bytes longer, else it
  was made for another account: usage error;
- the signature's type byte must be the key's, and an Ed25519 signature must verify under
  `ZBC-NODE-OWNER-V1`: else exit 10 (`verify_failed`). A key or an `R` of small order is refused here
  as the node refuses it (`signing.md` 1a). An ML-DSA-44 signature is not verified by the ports;
- when the latest block was read: `latest height + 1 > the proof's height + 720` means the proof is
  too old, a usage error. With `--offline` no block is read (the line names its own) and nothing is
  asked of a node.

**What the output says of it.** When the proof in the body came from a line, the JSON has
`proof_verified`: `true` when its signature was verified here, `false` for an ML-DSA-44 line. With
`false` the tool also writes this one line to standard error:

    the proof's ML-DSA-44 signature was not checked here: check the line with the C++ zbc-cli before sending

A line only read for the node's name (`remove-node`, the present node of a key change) has neither. Nothing is
said either when the tool made the proof itself. The C++ tools check both kinds and have no such member.

**Which port signs.** The C++ tools sign with both key types. The other ports (TypeScript and
JavaScript, Python, Go, Rust, Kotlin, Swift, PHP, Perl) sign with Ed25519 and take the proof line
for ML-DSA-44; they take it for Ed25519 too.

A node's `ZNK_` name alone proves nothing. It is taken where nothing has to be proven: in
`remove-node`, and for the present key in a key change. `remove-node` with a name builds the same 32
bytes on both layouts. The C++ tools also take the name alone to raise a node's stake: the body then ends after
`locked_balance`, without a proof (rule `node_raise_by_owner`). The other ports do not build that body yet.

## 9. Changing a node's key

    update-node <owner key> <node> <locked_balance> <new_node_privkey>

- `<node>` names the node as it is now: its `ZNK_` name, its proof line or its key.
- `<new_node_privkey>` is the new key as `ed25519:<64 hex>` (the port makes its proof at the latest
  block), or the proof line made with the new key for this owner (`zoobc-node --node-proof <node.conf>
  --next --account <owner>`). The new key proves itself; the old one may be lost.
- `locked_balance` is the node's present stake, or 0 for a node that locks nothing.
- The body is `key_hash ‖ locked_balance ‖ new typed_key ‖ proof by the new key` (section 4). A new
  key that is the present key is a usage error. On a chain with bare node keys the command is refused.
- The output adds `new_node_znk`, `new_node_key_type`, `new_node_key_hash` and `key_change`, one
  sentence on what follows.

What follows a key change, on the chain: it takes effect `node_key_change_delay_blocks` after its
block (`GET /api/v1/blockchain/fee-params`), and until then the node works with its old key. Votes
cast with the old key stop counting. The replaced key can never be used again, by this node or any
other.

## 10. The key proof of a gateway and a relay

`RegisterGateway` (36) and `RegisterRelay` (48) end with a signature by the key they register (rule
`registry_key_proof_of_possession`), so that nobody registers a key that is not theirs:

    key_proof = Ed25519(registered key's seed, tag ‖ genesis_hash (32) ‖ sender account (36) ‖ body before it)
    tag       = "ZBC-REGISTER-GATEWAY" or "ZBC-REGISTER-RELAY", ASCII, no terminator

`register-gateway` takes `gateway_privkey` or `key_proof` after the url, `register-relay`
`relay_privkey` or `key_proof`: exactly one of the two. The private key is best left out of the command line:
`ZBC_REGISTERED_KEY`, or `-` and standard input (`cli-contract.md` 1). A given key counts whether it was typed or came from the variable. The private key must be the registered key's.
A `key_proof` given (128 hex) is verified before signing: exit 10 when the registered key did not
make it for this sender, chain, key, domain and url. The proof binds the chain, so `--genesis v1` is
a usage error. The vectors are `key_proofs` in `vectors/node-keys.json`.
