<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# Kotlin (JVM and Android)

One Gradle project, group `foundation.zoobc`, artifact `zbc`: a JVM library usable from Kotlin
and Java (every entry point is a plain class or a `@JvmStatic` function) and the `zbc-cli`
command line. Ed25519, BLAKE2b and the address encodings are implemented in the library;
SHA3-256, SHA-512, HMAC and PBKDF2 come from the JDK; HTTP is spoken on the JDK's sockets (`Api.kt`), so
that no redirect is ever followed and an answer is read to a bound. The only
dependency is `kotlinx-serialization-json`. Bytecode targets JVM 17 (Android desugaring not
needed); build with any JDK 17 or newer and Gradle 8.5 or newer (no wrapper is committed:
install Gradle from gradle.org or your package manager).

```
cd kotlin
gradle test                          # every vector in ../spec/vectors through the library and the CLI
gradle installDist                   # build/install/zbc-cli/bin/zbc-cli
gradle jar                           # build/libs/zbc-<version>.jar (the library, plus the CLI main class)
```

## Use the command line

```
build/install/zbc-cli/bin/zbc-cli send-zbc <64 hex key> ZBC_... 100000000 --api https://<gateway or node>
build/install/zbc-cli/bin/zbc-cli send-zbc - ZBC_... 100000000 --genesis <64 hex> --timestamp 1700000000 --offline    # no node
printf '%s' '{"recipient":"ZBC_...","amount":100000000}' | ZBC_KEY=<64 hex> build/install/zbc-cli/bin/zbc-cli send-zbc --json-input
build/install/zbc-cli/bin/zbc-cli approve-escrow - 0 <escrowed tx hash>
build/install/zbc-cli/bin/zbc-cli sign-message <64 hex key> "text" --genesis <hex>   # ZBC-MSG-v2: bound to one chain (or ask a node via --api)
build/install/zbc-cli/bin/zbc-cli verify-message ZBC_... "text" <signature> --genesis <hex>   # exit 0 valid, 10 not; v1 is refused since 2026-12-01
build/install/zbc-cli/bin/zbc-cli help send-zbc                                    # the fields of one command
build/install/zbc-cli/bin/zbc-cli send-zbc --help                                  # options, environment, exit codes
```

The contract every command follows is [`../spec/cli-contract.md`](../spec/cli-contract.md). All
86 transaction commands of `../spec/transactions` are subcommands, and so are the ten commands of
`../spec/helpers.json` that send no transaction and the three message commands: `zbc-cli list` names
all 99. The build copies the spec files into the jar (`zbc/transactions/*.json`, `zbc/helpers.json`)
and the command table is read from them at run time, so a new row in the spec is a rebuild, not new code.
The bodies a table cannot say are in `Custom.kt` and `Commands.kt` ([`../spec/commands.md`](../spec/commands.md)),
the commands that send no transaction in `Helpers.kt`. `--encrypt` seals `--message` to a ZBC recipient exactly as the
C++ tools do (`../spec/signing.md` 8; X25519, HSalsa20, XSalsa20 and Poly1305 in `Encryption.kt`, JDK only) and
`zbc-cli decrypt-message <recipient key> <message_hex>` opens a sealed field; in the library, `Encryption.seal` and
`Encryption.openSealed`.

Text that is not ASCII (a message, an escrow's instruction, a decline's reason, a file's name) needs a UTF-8 locale on the
command line: under `LC_ALL=C`, `POSIX` or no locale at all (cron, a systemd unit, a bare container) the Java runtime reads
each such character as U+FFFD. The tool refuses such an argument, exit 2, nothing signed; run it with `LC_ALL=C.UTF-8`, or
give the values with `--json-input`, which is read as UTF-8 whatever the locale.

Every member of the JSON of `--json-input` is read or refused, never passed over ([`../spec/cli-contract.md`](../spec/cli-contract.md) 1):
a misspelt name, `"offline": "true"` in place of `true`, an escrow that is a text, or bytes that are no UTF-8 are exit 2, nothing signed
and nothing asked. An empty text in the place of a parameter that has a default is that default.

### Keep the keys off the command line

A private key typed as an argument is visible to every user of the machine in the process list, and it stays in the
shell's history. Give the sender's key as `-` with `ZBC_KEY`; any other private key as `-` (one line of standard input)
or `@env` with the variable its command names (`ZBC_NODE_KEY`, `ZBC_NEW_NODE_KEY`, `ZBC_REGISTERED_KEY`; a voucher's QR text: `ZBC_VOUCHER`; `update-node` reads its new key from the variable only when you write `@env`); or all of
them in the JSON of `--json-input`. No key on the command line, with both variables set from a file only you can read:

```
zbc-cli register-gateway - <gateway key> gw.example.org https://gw.example.org @env      # ZBC_KEY, ZBC_REGISTERED_KEY
```

At a terminal nothing of a key or of a voucher's QR text is shown while it is typed, for `-` and at the prompts of `--verbose`, also
when standard output goes to a file; after an interrupt the terminal shows again what is typed. The tool sets the terminal with `stty`;
where there is none (Windows) it takes the Java runtime's console.

### Many payments, vouchers

```
zbc-cli send-zbc-batch - payments.csv                    # lines of recipient,amount; 25 payments per transaction, the fee per payment
zbc-cli voucher-create - 10 100000000 172800             # writes the ten QR texts to a file only you can read, before it signs
ZBC_VOUCHER='ZBCV1:...' zbc-cli voucher-claim @env ZBC_...
```

The file of `voucher-create` is the vouchers' money. Its name says what became of them: `.unconfirmed` until a node
took the transaction, `.refused` when it did not.

A batch file saved by a spreadsheet is read as it is: a byte-order mark at the start of the file and one pair of double quotes around
a field are taken off. Every line is checked before anything is signed, and a refusal names the line; what may be a private key in it
is not repeated.

## Use the library

```kotlin
import foundation.zoobc.zbc.*

val kp = KeyPair.fromHex("<64 hex seed>")                 // kp.address (ZBC_), kp.nodeAddress (ZNK_), kp.accountBytes
val (acct, path) = Wallet.account("<12 or 24 words>", 0)  // m/44'/883'/0'

val genesis = Encoding.hexToBytes("<64-hex genesis block hash>")    // the chain signed for (or client.signingRule().genesisHash)
val s = Message.sign(kp, "hello".toByteArray(), genesis)   // ZBC-MSG-v2 (chain-bound): address, digest, signature
Message.verify(kp.address, "hello".toByteArray(), Encoding.hexToBytes(s.signature), genesis)   // true; v1 signatures are refused since 2026-12-01

val client = Client("https://<gateway>", timeoutSeconds = 20)   // the bound of each wait on the node, not of a whole call
val ctx = client.signingRule()                             // SigningContext(2, genesis) from /api/v1/node/info; throws when the node names no chain
val tx = Transaction.sign(Transaction.SEND_ZBC, System.currentTimeMillis() / 1000, kp,
    Address.parseAccount("ZBC_...").bytes, 5_000_000, Transaction.sendZbcBody(100_000_000), ctx,
    escrow = Escrow("ZBC_...", commission = 0, timeout = 1_800_000_000, instruction = "on delivery"))
Encoding.bytesToHex(tx.hash)                               // the transaction hash
client.submitOrThrow(tx.payload, Encoding.bytesToHex(tx.hash))   // ToolError carries the contract's exit code; the answer must name the transaction
client.status(Encoding.bytesToHex(tx.hash))                // staging | mempool | confirmed | not_found
client.account(kp.address)                                 // balances
```

`--timeout` and `timeoutSeconds` bound each wait on the node (to connect, to send, for the next part of its
answer), not the whole call and not the whole command, which makes several calls. An answer is read up to
4 MiB (`Client.ANSWER_LIMIT`); a longer one throws `ToolError` with exit code 3. `Client.judgePost` says what
the answer to a submission means (accepted, refused, not sent, unknown), and `Client.nodeUrl` reads a node's URL
as every tool does.

From Java: `KeyPair.fromHex(...)`, `Message.sign(kp, bytes, genesis)`, `Transaction.sign(...)`,
`Address.parseAccount(...)`, `new Client(url, 20)` are all static or ordinary methods. Offline signing
takes `SigningContext.of("<genesis hex>")` (or `"v1"`) instead of asking the node. Every body of
`../spec/transactions` is available through `Body.build(def, params, ctx)` with
`Spec.command("issue-token")` and friends; `Commands.build` makes the transactions a table row cannot say
(sender lists and blocking lines, a decline, an escrow by a fact, an outside source, a group consent), and
`Commands.senderEntry`, `Commands.groupConsentDigest`, `Commands.voucherQr`, `Commands.readBatch`,
`Helpers.cancelPendingDigest` and `Helpers.checkWalletNotice` are there on their own. `Custom` has
`multisigAddress`, `multisigParticipantDigest`, `storedFileOwnerRoot` and `claimNotice`.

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
`NodeKeys.typedNodeKeys(client.nodeInfo(), client.feeParams())`
says which it is, or that it is not known.

In the library `NodeKeyPair.fromText("ed25519:<64 hex>")` is the node as a sender and
`NodeKeys.proofOfOwnership` its proof; `NodeKey(typed)` gives any typed key's `hash`, `name`, `id` and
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
so. Check such a line with the C++ `zbc-cli` before sending. In the library `NodeProof.verifiedHere` says which it was.

What a node's answer holds is of the kind `../spec/commands.md` names, or the call throws `ToolError` with exit code 1 and nothing is
signed: `client.latestBlock()`, `Commands.openVouchers`, `Commands.namedFee` (the fee a node names for a claim or a reply),
`Commands.listHolder` and `Commands.build` never cut a number to fit and never read a text as one. `JsonText.parse` is the one reader of
JSON; it gives null for a text that is not wholly JSON.

## Layout

```
src/main/kotlin/foundation/zoobc/zbc/
  Ed25519.kt Blake2b.kt Encoding.kt Bip39Words.kt   primitives and encodings
  Address.kt Keys.kt Message.kt Transaction.kt       the core
  Spec.kt Body.kt Custom.kt Errors.kt                descriptions, serialiser, custom parts, errors and what may be a typed key
  Commands.kt Helpers.kt                             the commands a table row cannot say; the commands that send nothing
  Api.kt JsonText.kt                                 the node client; JSON as a node writes it, and nothing else
  NodeKeys.kt Encryption.kt                          typed node keys; sealed messages
  cli/Main.kt cli/Terminal.kt                        zbc-cli; the terminal a key is typed at
src/test/kotlin/.../VectorsTest.kt                   the vector suite (kotlin.test); StandIn.kt is its stand-in node
src/test/kotlin/.../SaidAndAnsweredTest.kt           what a person, a file or a node says is of its kind, or it is refused
```

Ed25519 here is `BigInteger` arithmetic: the scalar multiplication takes the same path for every
key, but `BigInteger` is not constant time. Keep private keys on machines you trust.
