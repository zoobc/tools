<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# Go

One module, `github.com/zoobc/tools/go`, on the standard library only (`crypto/ed25519`,
`crypto/sha3`, `crypto/pbkdf2`; BLAKE2b for SS58 is in the package). Package `zbc` is the
library (keys, addresses, message signing, the transaction envelope and chain-bound digest, every
transaction body, the node client); `cmd/zbc-cli` is the combined command line and `cmd/zbc-*`
one program per transaction, as the C++ tools have. Go 1.24 or newer.

```
cd go
go test ./...                       # every vector in ../spec/vectors through the library and the CLI
go build -o bin/ ./cmd/...          # zbc-cli and the 48 single-purpose programs into bin/
go install ./cmd/zbc-cli            # or just the combined command onto $GOPATH/bin
```

## Use the command line

```
zbc-cli send-zbc <64 hex key> ZBC_... 100000000 --api https://<gateway or node>
zbc-send - ZBC_... 100000000 --genesis <64 hex> --timestamp 1700000000 --offline    # no node
printf '%s' '{"recipient":"ZBC_...","amount":100000000}' | ZBC_KEY=<64 hex> zbc-cli send-zbc --json-input
zbc-cli approve-escrow - 0 <escrowed tx hash>
zbc-cli sign-message <64 hex key> "text" --genesis <64 hex>        # ZBC-MSG-v2, bound to that chain (or --api a node)
zbc-cli verify-message ZBC_... "text" <signature> --genesis <64 hex> # exit 0 valid, 10 not; v1 is refused since 2026-12-01
zbc-cli help send-zbc                                    # the fields of one command
zbc-cli send-zbc --help                                  # options, environment, exit codes
```

The contract every command follows is [`../spec/cli-contract.md`](../spec/cli-contract.md). All
86 transaction commands of `../spec/transactions` are subcommands, and so are the 10 commands of
`../spec/helpers.json` that send no transaction; the 48 that the C++ tools also ship as single programs exist
under `cmd/` with the same names. `internal/gen` writes `zbc/commands_gen.go` and those `cmd/` programs from the
spec, so a new type the table can say is a regeneration (`go run ./internal/gen`), not new code. The bodies a table
cannot say are in `zbc/custom.go` and `zbc/commands.go` ([`../spec/commands.md`](../spec/commands.md)), the commands
that send no transaction in `zbc/helpers.go`. `--encrypt` seals `--message` to a ZBC recipient exactly as the C++ tools do (`../spec/signing.md` 8:
X25519 from `crypto/ecdh`, HSalsa20, XSalsa20 and Poly1305 in `zbc/encryption.go`) and `zbc-cli decrypt-message
<recipient key> <message_hex>` opens a sealed field; in the package, `Seal` and `OpenSealed`.

### What is said is signed, or refused

Every member of the object of `--json-input` is read or refused, never passed over (`../spec/cli-contract.md` 1). The
names are exact: `"Amount"` is an unknown field, and so is an option that is typed only (`encrypt`, `chain`, `genesis`).
A parameter is a text or a whole number from -2^63 to 2^64 - 1, read with every digit; `offline`, `hex` and `verbose`
are `true` or `false`; `escrow` is an object with `approver`, `commission`, `timeout` and `instruction`. Anything else
is exit 2 before a node is asked: `"offline": "true"` sends nothing, and `"escrow": "ZBC_..."` signs nothing. A typed
`--offline`, `--hex` or `--verbose` stays, whatever the JSON says. Of two members of one name the last counts.

An empty text in the place of a parameter that has a default is the default, typed or in the JSON; only a multisig's
`nonce` is refused when it is given empty. The bounds of a description (`min`, `max`, `min_bytes`, `max_bytes`,
`not_zero`, `zbc_only`) are checked in one place, `zbc.ValidateParam`, before anything is asked. A field behind a length
of one or two bytes is never cut: more than 255 or 65535 bytes is exit 2, `<name> is longer than 65535 bytes`.

What a command signs from a node's answer is of the kind [`../spec/commands.md`](../spec/commands.md) names, or
nothing is signed (exit 1): a fee, an amount or an id that comes as a text, a fraction or `true` is no answer.

### Keep the keys off the command line

A private key typed as an argument is visible to every user of the machine in the process list, and it stays in the
shell's history. Give the sender's key as `-` with `ZBC_KEY`; any other private key as `-` (one line of standard input)
or `@env` with the variable its command names (`ZBC_NODE_KEY`, `ZBC_NEW_NODE_KEY`, `ZBC_REGISTERED_KEY`; a voucher's QR text: `ZBC_VOUCHER`; `update-node` reads its new key from the variable only when you write `@env`); or all of
them in the JSON of `--json-input`. A key or a voucher's QR text typed at a terminal, after `-` or at a prompt of
`--verbose`, is not shown, on Linux and macOS; on any other
system (Windows among them) this program cannot hide it, so it reads no key from a terminal there (exit 2): give it
through its variable or a pipe. No key on the command line, with both variables set from a file only you can read:

```
zbc-cli register-gateway - <gateway key> gw.example.org https://gw.example.org @env      # ZBC_KEY, ZBC_REGISTERED_KEY
```

No error and no progress line repeats a typed value that may be a key: 48 or more hex characters in a row, or a value
that is hex but for one or two characters. It is named by its length instead. Typed is also what the JSON of
`--json-input` says, not only how it is written (a key with one character as `\u0063`), and every line of a batch file.

### Many payments, vouchers

```
zbc-cli send-zbc-batch - payments.csv                    # lines of recipient,amount; 25 payments per transaction, the fee per payment
zbc-cli voucher-create - 10 100000000 172800             # writes the ten QR texts to a file only you can read, before it signs
ZBC_VOUCHER='ZBCV1:...' zbc-cli voucher-claim @env ZBC_...
```

A batch file may be one a spreadsheet saved: a byte-order mark at its start and double quotes around a field are
dropped. A line that is refused is named by its number; when it holds a private key that a blank broke in two, nothing
of the line is repeated. The fee is paid per line: one that times the lines of a transaction is more than
9223372036854775807 is refused before a node is asked.

The file of `voucher-create` is the vouchers' money. Its name says what became of them: `.unconfirmed` until a node
took the transaction, `.refused` when it did not.

## Use the library

```go
import "github.com/zoobc/tools/go/zbc"

kp, _ := zbc.KeyPairFromHex("<64 hex seed>")       // kp.Address() ZBC_, kp.NodeAddress() ZNK_, kp.AccountBytes()
acct, path, _ := zbc.WalletAccount("<12 or 24 words>", 0, "")   // m/44'/883'/0'

s, _ := zbc.SignMessage(kp, []byte("hello"), genesis)   // ZBC-MSG-v2 (chain-bound): Address, Digest, Signature
zbc.VerifyMessage(kp.Address(), []byte("hello"), sig, genesis)
zbc.VerifyMessageAny(addr, msg, sig, genesis, time.Now().Unix())   // v2; v1 signatures are refused since 2026-12-01

c := zbc.NewClient("https://<gateway>", 20)        // 20 s: the bound of each wait on the node, not of a whole call
ctx, err := c.SigningRule()                        // {2, genesis} from /api/v1/node/info; an error when the node names no chain
to, _ := zbc.ParseAccount("ZBC_...", "", "recipient")
tx, _ := zbc.SignTransaction(zbc.Unsigned{Type: zbc.TypeSendZBC, Timestamp: time.Now().Unix(), Sender: kp.AccountBytes(),
    Recipient: to.Bytes(), Fee: 5000000, Body: zbc.SendZBCBody(100000000),
    Escrow: &zbc.Escrow{Approver: "ZBC_...", Timeout: 1800000000, Instruction: "on delivery"}}, kp, ctx)
hex.EncodeToString(tx.Hash)                        // the transaction hash
c.SubmitOrFail(tx.Payload, hex.EncodeToString(tx.Hash))   // *zbc.ToolError carries the contract's exit code; the answer must name the transaction
c.Status(hex.EncodeToString(tx.Hash))              // staging | mempool | confirmed | not_found
c.Account(kp.Address())                            // balances
```

The time-out of `NewClient` and `--timeout` bound each wait on the node (to connect, to send, for the next part of its
answer), not the whole call and not the whole command, which makes several calls. An answer is read up to
4 MiB (`zbc.AnswerLimit`); a longer one is a `*zbc.ToolError` with exit code 3. No redirect is followed, a request is
made once and asks for the body as it is (no `Accept-Encoding`), and a node's
URL is http or https and nothing else (`zbc.NodeURL`).

Offline: `zbc.SigningContextOf("<genesis hex>")` (or `"v1"`) instead of `SigningRule`. Every body
of `../spec/transactions` the table can say is available through `zbc.BuildBody(def, params, ctx)` with
`zbc.CommandByName["issue-token"]` and friends; `zbc.Build` makes the parts of the commands of
[`../spec/commands.md`](../spec/commands.md) (sender lists, blocking lines, declines, escrow facts, outside sources,
account groups), `ReadBatch` and `BatchBody` a batch, `VoucherQR` and `VoucherCreateBody` a voucher, `RunHelper` the
commands that send nothing. `OpenVouchers`, `NamedFee`, `AnsweredHolder` and `OfKinds` read a node's answer and refuse
one of another kind (exit 1) instead of cutting a value to fit; `ParseKey32` reads a registry key and refuses an
account's address. `SenderEntry`, `GroupConsentDigest`, `CancelPendingDigest`, `CheckWalletNotice`,
`JudgePost`, `MultisigAddress`, `MultisigParticipantDigest`, `StoredFileOwnerRoot` and `ProofOfOwnership` are exported.
`zbc.Ed25519Verify` refuses what the node refuses: a key or an R of small order, whatever its sign bit
(`../spec/signing.md` 1a).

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
`zbc.TypedNodeKeys(info, c.FeeParams())`, with `info` from `c.NodeInfo()`,
says which it is, or that it is not known.

In the library `zbc.NodeKeyPairFromText("ed25519:<64 hex>")` is the node as a sender and
`zbc.TypedProofOfOwnership` its proof; `zbc.NodeKeyFromTyped` gives any typed key's `Hash`, `Name`,
`ID` and `AccountBytes`; `RegisterNodeBody`, `UpdateNodeBody` (a key change included),
`RemoveNodeBody` and `ClaimNodeBody` build the bodies. ML-DSA-44 keys are data: this port does not sign with them, so such a
node's proof must be made elsewhere.

A node's name (`ZNK_...`) is not an account: as recipient, escrow approver or any other account it is a
usage error on every chain ([`../spec/addresses.md`](../spec/addresses.md) 3). In the library
`zbc.ParseAccount` reads an account and refuses such a name, and the escrow and body builders use it;
`zbc.ParseAddress` is the plain decoder, for display and look-ups. Take a recipient's bytes from the first.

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
zbc/address.go      account types, ZBC_/ZBQ_/ZNK_/ZBS_ text form, ParseAddress and ParseAccount for every supported chain
zbc/encoding.go     base32, base58/base58check, bech32/bech32m, SS58, Keccak-256; zbc/blake2b.go
zbc/keys.go         seed -> key pair; BIP-39 + SLIP-10 wallets (zbc/bip39_words.go)
zbc/ed25519.go      Ed25519Verify: the standard library's, after the node's refusals (small order, canonical encoding)
zbc/message.go      ZBC-MSG-v2 (chain-bound); ZBC-MSG-v1 verified until 2026-12-01
zbc/transaction.go  envelope, escrow block, digest, signature, hash, submit payload
zbc/body.go         the data-driven body serialiser; zbc/custom.go the hand-written parts
zbc/commands.go     batches, vouchers, sender lists, blocking lines, escrow requests, sources, groups (../spec/commands.md)
zbc/helpers.go      the commands that send no transaction
zbc/node_key.go     typed node keys: hash, name, account, proof, bodies
zbc/api.go          the node/gateway client: the URL rule, no redirect, 4 MiB, what a submission's answer means
zbc/errors.go       exit codes, ToolError, and the rule that no typed key is repeated
zbc/spec.go         the command table; zbc/commands_gen.go is generated from ../spec/transactions and ../spec/helpers.json
cli/                zbc-cli (Run) and the one-command entry the tool programs use (RunTool)
cmd/zbc-cli/        the combined command;  cmd/zbc-*/  one program per transaction (generated)
internal/gen/       writes commands_gen.go and cmd/zbc-*/ from ../spec
internal/standin/   stand-ins of a node that answers wrongly, for the tests
```
