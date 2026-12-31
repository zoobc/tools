<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# Swift (iOS, macOS, Linux)

One Swift package: the `ZBC` library (keys, addresses, message signing, the transaction envelope
and chain-bound digest, every transaction body, the node client) and the `zbc-cli` executable.
SHA-256, SHA-512, HMAC and X25519 come from [swift-crypto](https://github.com/apple/swift-crypto),
which is CryptoKit on Apple platforms. Ed25519, SHA3-256, Keccak-256 and BLAKE2b are in the package:
CryptoKit has no SHA-3, and its Ed25519 signatures are randomised, so they would never equal the
signature the reference tools and every other port produce for the same bytes; `Ed25519.swift`
signs deterministically per RFC 8032 (some tens of milliseconds for a whole run with one signature
in a release build, much slower in debug) and verifies by the node's own rule, which refuses a key or an R of small order
(`../spec/signing.md` 1a). HTTP is `URLSession` on Apple systems. On Linux it is libcurl, on which Foundation's `URLSession` runs there: `Curl.swift` calls the library
that Foundation has loaded, because `URLSession` there ends the whole program at a chunked answer with a trailer. Nothing more has to be installed
for it; in a program linked statically, where it is not found, `URLSession` is asked. Either way no redirect is followed, an answer is asked for that is not
compressed (`Accept-Encoding: identity`) and read up to 4 MiB. Apple's `URLSession` keeps three
things to itself: it asks a second time for what is only read when the connection breaks (never for a transaction that is sent), it refuses an answer that names both a transfer
coding and a length, and it does not say when a chunked answer lacks its last chunk. Swift 5.9 or newer; macOS 12 / iOS 15 or newer; Linux with the
swift.org toolchain.

```
cd swift
swift test -c release              # the vectors of ../spec/vectors through the library and the CLI (debug builds sign slowly);
                                   # commands.json is run by ../scripts/check-commands-cli.py against the release build
swift build -c release             # .build/release/zbc-cli
swift run gen                      # regenerate Sources/ZBC/CommandsGen.swift from ../spec/transactions
```

Add to another package with `.package(url: "https://github.com/zoobc/tools.git", branch: "main")`
and depend on the product `ZBC` (the package manifest is in `swift/`; from a checkout use
`.package(path: "../tools/swift")`).

## Use the command line

```
.build/release/zbc-cli send-zbc <64 hex key> ZBC_... 100000000 --api https://<gateway or node>
.build/release/zbc-cli send-zbc - ZBC_... 100000000 --genesis <64 hex> --timestamp 1700000000 --offline    # no node
printf '%s' '{"recipient":"ZBC_...","amount":100000000}' | ZBC_KEY=<64 hex> .build/release/zbc-cli send-zbc --json-input
.build/release/zbc-cli approve-escrow - 0 <escrowed tx hash>
.build/release/zbc-cli sign-message <64 hex key> "text" --genesis <hex>   # ZBC-MSG-v2: bound to one chain (or ask a node via --api)
.build/release/zbc-cli verify-message ZBC_... "text" <signature> --genesis <hex>   # exit 0 valid, 10 not; v1 is refused since 2026-12-01
.build/release/zbc-cli help send-zbc                                    # the fields of one command
.build/release/zbc-cli send-zbc --help                                  # options, environment, exit codes
```

The contract every command follows is [`../spec/cli-contract.md`](../spec/cli-contract.md). All
86 transaction commands of `../spec/transactions` are subcommands, and so are the 10 commands of
`../spec/helpers.json` that send no transaction; `swift run gen` embeds both into
`Sources/ZBC/CommandsGen.swift`, so a new command a table can say is a regeneration, not new code.
The bodies a table cannot say are in `Custom.swift` and `Commands.swift`
([`../spec/commands.md`](../spec/commands.md)), the commands that send no transaction in `Helpers.swift`.
`--encrypt` seals `--message` to a ZBC recipient exactly as the C++ tools do (`../spec/signing.md` 8: X25519 from
CryptoKit / swift-crypto, HSalsa20, XSalsa20 and Poly1305 in `Encryption.swift`) and `zbc-cli decrypt-message <recipient key>
<message_hex>` opens a sealed field; in the library, `Encryption.seal` and `Encryption.openSealed`.

### Keep the keys off the command line

A private key typed as an argument is visible to every user of the machine in the process list, and it stays in the
shell's history. Give the sender's key as `-` with `ZBC_KEY`; any other private key as `-` (one line of standard input)
or `@env` with the variable its command names (`ZBC_NODE_KEY`, `ZBC_NEW_NODE_KEY`, `ZBC_REGISTERED_KEY`; a voucher's QR
text: `ZBC_VOUCHER`; `update-node` reads its new key from the variable only when you write `@env`); or all of
them in the JSON of `--json-input`. `--verbose` at a terminal asks for what is missing, and nothing of a private key or of
a voucher's text is shown while you type it. No key on the command line, with both variables set from a file only you can read:

```
zbc-cli register-gateway - <gateway key> gw.example.org https://gw.example.org @env      # ZBC_KEY, ZBC_REGISTERED_KEY
```

No refusal repeats a value that may be a key: 48 hex characters in a row that were typed, or a typed value of 60 to
130 characters that is hex but for one or two of them, are named by their length and not shown
(`../spec/cli-contract.md` 4).

### The JSON of `--json-input`

The names are the parameters of the command, with `fee`, `timestamp`, `timeout_seconds`, `api_url`, `message`, `offline`,
`hex`, `verbose` and `escrow` beside them (`../spec/cli-contract.md` 1). Each member is read or refused: an unknown name, a member of the
wrong kind, an escrow without its approver, bytes that are no UTF-8 or half of a surrogate pair are exit code 2, and nothing
is signed. An option typed on the command line stays, whatever the JSON says.

### Many payments, vouchers

```
zbc-cli send-zbc-batch - payments.csv                    # lines of recipient,amount; 25 payments per transaction, the fee per payment
zbc-cli voucher-create - 10 100000000 172800             # writes the ten QR texts to a file only you can read, before it signs
ZBC_VOUCHER='ZBCV1:...' zbc-cli voucher-claim @env ZBC_...
```

The file of payments may be one that a spreadsheet saved: a byte-order mark at its start and a pair of quotes around a field
are dropped. The fields are parted by commas, tabs or blanks, so an amount has no comma in it.

The file of `voucher-create` is the vouchers' money. Its name says what became of them: `.unconfirmed` until a node
took the transaction, `.refused` when it did not.

## Use the library

```swift
import ZBC

let kp = try KeyPair(hex: "<64 hex seed>")                  // kp.address ZBC_, kp.nodeAddress ZNK_, kp.accountBytes
let (acct, path) = try Wallet.account("<12 or 24 words>", index: 0)   // m/44'/883'/0'

let genesis = Enc.unhex("<64-hex genesis block hash>")!      // the chain signed for (or client.signingRule().genesisHash)
let s = Message.sign(kp, Array("hello".utf8), genesisHash: genesis)   // ZBC-MSG-v2 (chain-bound): address, digest, signature
Message.verify(kp.address, Array("hello".utf8), Enc.unhex(s.signature)!, genesisHash: genesis)   // true; v1 signatures are refused since 2026-12-01

let client = Client(api: "https://<gateway>", timeoutSeconds: 20)   // the bound of each wait on the node, not of a whole call
let ctx = try client.signingRule()                          // version 2 + genesis from /api/v1/node/info; throws when the node names no chain
let tx = try Transaction.sign(type: Transaction.sendZBC, timestamp: Int64(Date().timeIntervalSince1970), sender: kp,
    recipient: try Address.parseAccount("ZBC_...").bytes, fee: 5_000_000, body: Transaction.sendZBCBody(100_000_000), ctx: ctx,
    escrow: Escrow(approver: "ZBC_...", commission: 0, timeout: 1_800_000_000, instruction: "on delivery"))
Enc.hex(tx.hash)                                            // the transaction hash
try client.submitOrThrow(tx.payload, txHash: Enc.hex(tx.hash))   // ToolError carries the contract's exit code; the answer must name the transaction
try client.status(Enc.hex(tx.hash))                         // staging | mempool | confirmed | not_found
try client.account(kp.address)                              // balances
```

`--timeout` and `timeoutSeconds` bound each wait on the node (to connect, to send, for the next part of its
answer), not the whole call and not the whole command, which makes several calls. An answer is read up to
4 MiB (`Client.answerLimit`); a longer one throws `ToolError` with exit code 3. The node's URL is http or https and
nothing else (`NodeURL.read`); a redirect is an answer, never a place to go.

Offline: `try SigningContext.of("<genesis hex>")` (or `"v1"`) instead of `signingRule()`. Every
body of `../spec/transactions` is available through `Body.build(def, params, ctx)` with
`Spec.command("issue-token")` and friends; `Custom.multisigAddress`, `Custom.proofOfOwnership` and
the custom builders are public, and `Commands.build` makes the body and the recipient of the commands of
`../spec/commands.md` (batches, vouchers, sender lists, blocking lines, escrow requests, sources, groups).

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
`NodeKeys.typedNodeKeys(client.nodeInfo(), feeParams: client.feeParams())`
says which it is, or that it is not known.

In the library `NodeKeys.keyPair("ed25519:<64 hex>")` is the node as a sender and
`NodeKeys.proofOfOwnership` its proof; `NodeKey(typed:)` gives any typed key's `hash`, `name`, `id` and
`accountBytes`; `NodeKeys.registerBody`, `updateBody` (a key change included), `removeBody` and
`claimBody` build the bodies. ML-DSA-44 keys are data: this port does not sign with them, so such a
node's proof must be made elsewhere.

A node's name (`ZNK_...`) is not an account: as recipient, escrow approver or any other account it is a
usage error on every chain ([`../spec/addresses.md`](../spec/addresses.md) 3). In the library
`Address.parseAccount` reads an account and refuses such a name, and the escrow and body builders use it;
`Address.parse` is the plain decoder, for display and look-ups. Take a recipient's bytes from the first.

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
so. Check such a line with the C++ `zbc-cli` before sending.

## Layout

```
Sources/ZBC/     Sha3 (SHA3-256, Keccak-256), Blake2b, Encoding (hex, base32, base58, bech32, SS58), Bip39Words,
                 Ed25519 (sign, verify, the points of small order), Address, Keys, Message, Encryption,
                 Transaction (envelope, escrow block, digest, hash, payload), Spec + CommandsGen (generated),
                 Body (the data-driven serialiser), Custom (the hand-written parts), NodeKeys (typed node keys),
                 Commands (batches, vouchers, sender lists, blocking lines, escrow requests, sources, groups),
                 Helpers (the commands that send no transaction), Json (the reader of a node's answers),
                 Api (the node/gateway client), Curl (its request on Linux), Errors (exit codes; what may be a key is not repeated), Cli
Sources/zbc-cli/ the command-line program, Terminal (a secret typed at a prompt)
Sources/gen/     writes CommandsGen.swift from ../spec/transactions and ../spec/helpers.json
Tests/ZBCTests/  the vector suite and the contract tests against a node on the loopback address (XCTest)
```
