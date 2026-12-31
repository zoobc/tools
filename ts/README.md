<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# TypeScript / JavaScript

One npm package, `@zoobc/tools`, for Node (20 or newer) and the browser, with no runtime
dependencies: SHA3-256, SHA-512, BLAKE2b and Ed25519 are implemented in TypeScript; HTTP is
the platform's `fetch` in a page and `node:http` in Node. It contains the library (keys, addresses, message signing, the
transaction envelope and chain-bound digest, every transaction body, the node client) and
`zbc-cli`, the same command line as the C++ tools, with the same exit codes and JSON.
`../js/zbc.js` is this package bundled into one file for a `<script>` tag (see `../js/README.md`).

```
cd ts
npm install          # dev dependencies only: typescript, esbuild, @types/node
npm test             # builds, then runs every vector in ../spec/vectors through the library and the CLI
node dist/cli.js list
```

## Use the command line

```
node dist/cli.js send-zbc <64 hex key> ZBC_... 100000000 --api https://<gateway or node>
node dist/cli.js send-zbc - ZBC_... 100000000 --genesis <64 hex> --timestamp 1700000000 --offline    # no node
printf '%s' '{"recipient":"ZBC_...","amount":100000000}' | ZBC_KEY=<64 hex> node dist/cli.js send-zbc --json-input
node dist/cli.js approve-escrow - 0 <escrowed tx hash>
node dist/cli.js sign-message <64 hex key> "text" --genesis <hex>   # ZBC-MSG-v2, bound to one chain (or ask a node with --api)
node dist/cli.js verify-message ZBC_... "text" <signature> --genesis <hex>   # exit 0 valid, 10 not; v1 is refused since 2026-12-01
node dist/cli.js help send-zbc                                    # the fields of one command
node dist/cli.js send-zbc --help                                  # options, environment, exit codes
```

`npm link` (or a global install of the package) puts `zbc-cli` on the path. The contract every
command follows, exit codes, options and JSON shape, is [`../spec/cli-contract.md`](../spec/cli-contract.md).
All 86 transaction commands of `../spec/transactions` are subcommands; their parameters and body
layouts are generated into `src/generated/commands.ts` by `scripts/gen-commands.mjs`, so a new
type in the spec is a regeneration, not new code. The bodies a table cannot say are in `src/custom.ts`
and `src/commands.ts` ([`../spec/commands.md`](../spec/commands.md)), the commands that send no
transaction in `src/helpers.ts`.

`--encrypt` seals `--message` to a ZBC recipient exactly as the C++ tools do (`../spec/signing.md` 8:
X25519, HSalsa20, XSalsa20 and Poly1305 are in `src/crypto`, no dependency), and `zbc-cli decrypt-message
<recipient key> <message_hex>` opens a sealed field. In the library: `seal(plaintext, recipientPublicKey)` and
`openSealed(field, recipientSeed)`.

With `--json-input` every member of the object is read or refused, never passed over: an unknown name, `"offline": "true"`
or an `escrow` that is a text ends the run with exit code 2, and nothing is signed. A whole number keeps every digit, also
above 2^53. An empty text in the place of a parameter with a default is the default. A token to stream is named once: `--token`
beside another `token_id` is refused ([`../spec/cli-contract.md`](../spec/cli-contract.md) 1).

### Keep the keys off the command line

A private key typed as an argument is visible to every user of the machine in the process list, and it stays in the
shell's history. Give the sender's key as `-` with `ZBC_KEY`; any other private key as `-` (one line of standard input)
or `@env` with the variable its command names (`ZBC_NODE_KEY`, `ZBC_NEW_NODE_KEY`, `ZBC_REGISTERED_KEY`; a voucher's QR text: `ZBC_VOUCHER`; `update-node` reads its new key from the variable only when you write `@env`); or all of
them in the JSON of `--json-input`. No key on the command line, with both variables set from a file only you can read:

```
zbc-cli register-gateway - <gateway key> gw.example.org https://gw.example.org @env      # ZBC_KEY, ZBC_REGISTERED_KEY
```

No refusal repeats what may be a key: a typed value with 48 hex characters in a row, or one of 60 to 130 characters
that is hex but for one or two of them, is named by its length and not shown
([`../spec/cli-contract.md`](../spec/cli-contract.md) 4). A host that would be looked up as 48 or more hex characters is refused before
anything is asked, also when it is typed with a soft hyphen, a fullwidth letter or `%63` in it.

An argument that is no UTF-8 is refused, exit code 2: Node gives a program U+FFFD in the place of its bytes. On Linux a U+FFFD that
was typed is known from one and signed; elsewhere it is refused too. A `ZBC_API` that is no UTF-8 is refused when a node would be asked,
and so are such a key or genesis hash of the environment and a line of standard input.

### Many payments, vouchers

```
zbc-cli send-zbc-batch - payments.csv                    # lines of recipient,amount; 25 payments per transaction, the fee per payment
zbc-cli voucher-create - 10 100000000 172800             # writes the ten QR texts to a file only you can read, before it signs
ZBC_VOUCHER='ZBCV1:...' zbc-cli voucher-claim @env ZBC_...
```

The file of `voucher-create` is the vouchers' money. Its name says what became of them: `.unconfirmed` until a node
took the transaction, `.refused` when it did not.

A batch file is read as a spreadsheet saves it: with a byte-order mark at its start, double quotes around the fields and
carriage returns. It is checked whole before anything is signed, and a refused line is named by its number; when a private key
with a blank in it may stand there, nothing of the line is repeated.

## Use the library

```ts
import { keyPairFromSeed, walletAccount, signMessage, verifyMessage, signTransaction, signingContext,
         sendZbcBody, approvalEscrowBody, parseAccount, Client, bytesToHex, hexToBytes, utf8 } from "@zoobc/tools";

const kp = keyPairFromSeed("<64 hex seed>");            // kp.address is the ZBC_ form, kp.nodeAddress the ZNK_ form
const acct = walletAccount("<12 or 24 words>", 0);       // m/44'/883'/0'

const s = signMessage(kp.seed, utf8("hello"), "<genesis hex>");   // ZBC-MSG-v2: { scheme, genesis_hash, address, digest, signature, ... }
verifyMessage(kp.address, utf8("hello"), s.signature, "<genesis hex>");   // true; v1 signatures are refused since 2026-12-01

const client = new Client({ api: "https://<gateway>", timeoutSeconds: 20 });   // the bound of each wait on the node, not of a whole call
const ctx = await client.signingRule();                  // { version: 2, genesisHash } from /api/v1/node/info; throws when the node names no chain
const tx = signTransaction({
  type: 1, timestamp: Math.floor(Date.now() / 1000), sender: kp.accountBytes,
  recipient: parseAccount("ZBC_...").bytes, fee: 5000000n, body: sendZbcBody(100000000n),
  escrow: { approver: "ZBC_...", commission: 0, timeout: 1800000000, instruction: "on delivery" },   // optional
}, kp, ctx);
bytesToHex(tx.hash);                                     // the transaction hash
await client.submitOrRaise(tx.payload, bytesToHex(tx.hash));   // throws a ToolError with the contract's exit code; the answer must name the transaction
await client.status(bytesToHex(tx.hash));                // staging | mempool | confirmed | not_found
await client.account(kp.address);                        // balances
```

`--timeout` and `timeoutSeconds` bound each wait on the node (to connect, to send, for the next part of its
answer), not the whole call and not the whole command, which makes several calls. An answer is read up to
4 MiB (`ANSWER_LIMIT`); a longer one throws a `ToolError` with exit code 3. A redirect is never followed, and the
node's URL is `http://` or `https://` and nothing else (`nodeUrl`). A node's answer is read by `readJson`: whole
numbers at their full width as `bigint`, and no `NaN`, no `Infinity` and no half of a surrogate pair, which are no JSON.

In Node, `import ... from "@zoobc/tools"` and `zbc-cli` ask with `nodeTransport` of `src/node-http.ts` (the package's
`node` entry names it as the default of every `Client`); in a browser the default is `fetchTransport`. Do not give
`fetchTransport` to a `Client` in Node: Node's `fetch` takes a chunked answer that ends without its last chunk and says
`Connection: close` as a whole answer (measured on Node 22), so a `node/info` cut short there would be signed for.
`nodeTransport` refuses it, and so does `fetch` in a browser (measured in Chromium 158). A program that does not load
the package by its name in Node (a bundler without the `node` condition, a file of `dist/` loaded by its path) sets it itself:
`import { nodeTransport } from "@zoobc/tools/node"`, then `setDefaultTransport(nodeTransport)` or
`new Client({ api, transport: nodeTransport })`.

Offline signing takes `signingContext("<genesis hex>")` (or `"v1"`) instead of asking the node.
Every body of `../spec/transactions` is available through `buildBody(def, params, ctx)` with
`COMMAND_BY_NAME.get("issue-token")` and friends; `custom.ts` exports `multisigAddress`,
`proofOfOwnership` (signed by the node key, `../spec/signing.md` 6) and the custom builders. The bodies of
`../spec/commands.md` come from `await build(def, params, sender, ctx, { client, chain })` (`feeGiven: true` when you pay a fee of
your own: the one a node names for a reply is then not looked at). What a node's answer holds is of the kind the
specification names, or a `ToolError` with exit code 1 is thrown; a number that does not fit the bytes it is written to is an
error, never cut, and so is a text with half of a surrogate pair, which has no UTF-8 form. Beside `build` the library exports `parseAccount`, `readBatch` and `batchBody`, `senderEntry`,
`groupConsentDigest`, `cancelPendingDigest`,
`voucherQr` and `parseVoucherQr`, `checkWalletNotice`, `judgePost`, and `runHelper` for the commands that send no
transaction.

## Typed node keys

The layout with bare node keys stays the default. The caller chooses the other one by the form of the node's key
([`../spec/node-keys.md`](../spec/node-keys.md)):

```
zbc-cli register-node - @env 100000000000                         # ZBC_NODE_KEY=<64 hex>: bare node keys, as always
zbc-cli register-node - @env 100000000000                         # ZBC_NODE_KEY=ed25519:<64 hex>: typed node keys
zbc-cli fee-vote-commit - <vote hash>                             # ZBC_KEY=ed25519:<64 hex>: from the node's own account, fee 0
```

When the tool asks a node (no `--genesis`), it learns which kind of node keys the chain has and refuses the
other kind; when it cannot learn it, it stops before signing for a node. In the library
`typedNodeKeys(await client.nodeInfo(), await client.feeParams())`
says which it is, or that it is not known.

In the library `nodeKeyPair("ed25519:<64 hex>")` is the node as a sender and `typedProofOfOwnership` its
proof; `nodeKeyFromTyped(<hex>)` gives any typed key's `hash`, `name`, `id` and `accountBytes`;
`registerNodeBody`, `updateNodeBody` (a key change included), `removeNodeBody` and `claimNodeBody`
build the bodies. ML-DSA-44 keys are data: this port does not sign with them, so such a
node's proof must be made elsewhere.

A node's name (`ZNK_...`) is not an account: as recipient, escrow approver or any other account it is a
usage error on every chain ([`../spec/addresses.md`](../spec/addresses.md) 3). In the library
`parseAccount` reads an account and refuses such a name, and the escrow and body builders use it;
`parseAddress` is the plain decoder, for display and look-ups. Take a recipient's bytes from the first.
A node's own account (type 17) receives nothing and approves no escrow: `signTransaction` refuses it.

An ML-DSA-44 node, a key change, a gateway's or relay's key proof ([`../spec/node-keys.md`](../spec/node-keys.md) 8 to 10):

```
zbc-cli register-node - 'ZBCNODE1:...' 100000000000               # the proof line the node's installer wrote: Ed25519 or ML-DSA-44
zbc-cli update-node - <ZNK_ name> <stake> 'ZBCNODE1:...'          # change the node's key: the NEW key's proof line, or ed25519:<64 hex>
zbc-cli remove-node - <ZNK_ name>                                 # nothing to prove: the name will do
zbc-cli register-gateway - <gateway key> <domain> <url> @env      # ZBC_REGISTERED_KEY; or "" and the key_proof it made
```

This port signs with Ed25519 and takes the proof line for an ML-DSA-44 node. A line made for another account, a line too
old (720 blocks) and an Ed25519 line whose signature is not the key's are refused before anything is signed. It cannot
check the signature of an ML-DSA-44 line: the output then has `"proof_verified": false` and one line on standard error says
so (in the library `proof.verifiedHere` is `false`). Check such a line with the C++ `zbc-cli` before sending.

## Layout

```
src/crypto/     sha3, sha2 (sha256, sha512, hmac, pbkdf2), blake2b, ed25519
src/util/       bytes, white space, JSON, base32, base58, bech32, ss58, the BIP-39 word list
src/address.ts  account types, ZBC_/ZBQ_/ZNK_/ZBS_ text form, parseAddress and parseAccount for every supported chain
src/keys.ts     seed -> key pair; BIP-39 + SLIP-10 wallets
src/message.ts  ZBC-MSG-v2 (chain-bound); ZBC-MSG-v1 verified until 2026-12-01
src/transaction.ts  envelope, escrow block, digest, signature, hash, submit payload
src/body.ts     the data-driven body serialiser; src/custom.ts the hand-written parts
src/commands.ts batches, vouchers, sender lists, blocking lines, escrow requests, sources, groups (../spec/commands.md)
src/helpers.ts  the commands that send no transaction
src/node-key.ts typed node keys: hash, name, account, proof, bodies
src/api.ts      the node/gateway client; src/node-http.ts its transport in Node (src/index.node.ts makes it the default there); src/util/json.ts the reader of a node's answer
src/errors.ts   exit codes, and what may be a key and is not repeated
src/cli.ts      zbc-cli
src/generated/  the command table, generated from ../spec/transactions
src/test/       the vector suite (node:test)
```

Ed25519 here is BigInt arithmetic: the scalar multiplication takes the same path for every key,
but BigInt operations are not constant time at the machine level. Keep private keys on machines
you trust, as with any pure-JavaScript signer.
