<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# Python

One pip package, `zbc-tools` (import name `zbc`), on the standard library only: `hashlib` gives
SHA3-256, SHA-512, BLAKE2b and PBKDF2; Ed25519 is implemented in `zbc/ed25519.py`; HTTP is
`urllib`. It contains the library (keys, addresses, message signing, the transaction envelope
and chain-bound digest, every transaction body, the node client) and `zbc-cli`, the same
command line as the C++ tools, with the same exit codes and JSON. Python 3.9 or newer.

```
cd py
python3 -m unittest -v          # every vector in ../spec/vectors through the library and the CLI
python3 -m zbc.cli list
pip install .                   # puts zbc-cli on the path
```

## Use the command line

```
zbc-cli send-zbc <64 hex key> ZBC_... 100000000 --api https://<gateway or node>
zbc-cli send-zbc - ZBC_... 100000000 --genesis <64 hex> --timestamp 1700000000 --offline    # no node
printf '%s' '{"recipient":"ZBC_...","amount":100000000}' | ZBC_KEY=<64 hex> zbc-cli send-zbc --json-input
zbc-cli approve-escrow - 0 <escrowed tx hash>
zbc-cli sign-message <64 hex key> "text" --genesis <64 hex>        # ZBC-MSG-v2, bound to that chain (or --api a node)
zbc-cli verify-message ZBC_... "text" <signature> --genesis <64 hex> # exit 0 valid, 10 not; v1 is refused since 2026-12-01
zbc-cli help send-zbc                                    # the fields of one command
zbc-cli send-zbc --help                                  # options, environment, exit codes
```

Without installing: `python3 -m zbc.cli ...` from `py/`. The contract every command follows is
[`../spec/cli-contract.md`](../spec/cli-contract.md). All 86 transaction commands of
`../spec/transactions` are subcommands; their parameters and body layouts are generated into
`zbc/_commands.py` by `scripts/gen_commands.py`. The bodies a table cannot
say are in `zbc/custom.py` and `zbc/commands.py` ([`../spec/commands.md`](../spec/commands.md)), the commands that send no transaction in `zbc/helpers.py`. `--encrypt` seals `--message` to a ZBC recipient exactly as the C++ tools do
(`../spec/signing.md` 8; X25519, HSalsa20, XSalsa20 and Poly1305 in `zbc/encryption.py`, standard library only) and
`zbc-cli decrypt-message <recipient key> <message_hex>` opens a sealed field; in the library, `seal` and `open_sealed`.

### Keep the keys off the command line

A private key typed as an argument is visible to every user of the machine in the process list, and it stays in the
shell's history. Give the sender's key as `-` with `ZBC_KEY`; any other private key as `-` (one line of standard input)
or `@env` with the variable its command names (`ZBC_NODE_KEY`, `ZBC_NEW_NODE_KEY`, `ZBC_REGISTERED_KEY`; a voucher's QR text: `ZBC_VOUCHER`; `update-node` reads its new key from the variable only when you write `@env`); or all of
them in the JSON of `--json-input`. No key on the command line, with both variables set from a file only you can read:

```
zbc-cli register-gateway - <gateway key> gw.example.org https://gw.example.org @env      # ZBC_KEY, ZBC_REGISTERED_KEY
```

### Many payments, vouchers

```
zbc-cli send-zbc-batch - payments.csv                    # lines of recipient,amount; 25 payments per transaction, the fee per payment
zbc-cli voucher-create - 10 100000000 172800             # writes the ten QR texts to a file only you can read, before it signs
ZBC_VOUCHER='ZBCV1:...' zbc-cli voucher-claim @env ZBC_...
```

The file of `voucher-create` is the vouchers' money. Its name says what became of them: `.unconfirmed` until a node
took the transaction, `.refused` when it did not.

## Use the library

```python
import zbc

kp = zbc.key_pair("<64 hex seed>")                 # kp.address (ZBC_), kp.node_address (ZNK_), kp.account_bytes
acct = zbc.wallet_account("<12 or 24 words>", 0)   # m/44'/883'/0'

s = zbc.sign_message(kp.seed, b"hello", genesis)    # ZBC-MSG-v2: dict with address, genesis_hash, digest, signature
zbc.verify_message(kp.address, b"hello", s["signature"], genesis)   # True; v1 signatures are refused since 2026-12-01

client = zbc.Client("https://<gateway>", timeout_seconds=20)   # the bound of each wait on the node, not of a whole call
ctx = client.signing_rule()                         # SigningContext(2, genesis) from /api/v1/node/info; raises when the node names no chain
tx = zbc.sign_transaction(zbc.SEND_ZBC, int(time.time()), kp, zbc.parse_account("ZBC_...").bytes,
                          5000000, zbc.send_zbc_body(100000000), ctx,
                          escrow=zbc.Escrow("ZBC_...", commission=0, timeout=1800000000, instruction="on delivery"))
tx.hash.hex()                                       # the transaction hash
client.submit_or_raise(tx.payload, tx.hash.hex())   # raises zbc.ToolError with the contract's exit code; the answer must name the transaction
client.status(tx.hash.hex())                        # staging | mempool | confirmed | not_found
client.account(kp.address)                          # balances
```

`--timeout` and `timeout_seconds` bound each wait on the node (to connect, to send, for the next part of its
answer), not the whole call and not the whole command, which makes several calls. An answer is read up to
4 MiB (`zbc.api.ANSWER_LIMIT`); a longer one raises `zbc.ToolError` with exit code 3.

Offline signing takes `zbc.SigningContext.of("<genesis hex>")` (or `"v1"`) instead of asking the
node. Every body of `../spec/transactions` is available through `zbc.build_body(spec, params,
sender)` with `zbc.COMMAND_BY_NAME["issue-token"]` and friends; `zbc.custom` has
`multisig_address`, `proof_of_ownership` (signed by the node key, `../spec/signing.md` 6) and the custom builders.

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
`zbc.typed_node_keys(client.node_info(), client.fee_params())`
says which it is, or that it is not known.

In the library `zbc.node_key_pair("ed25519:<64 hex>")` is the node as a sender and
`zbc.typed_proof_of_ownership` its proof; `zbc.NodeKey.from_typed(<hex>)` gives any typed key's
`hash`, `name`, `id` and `account_bytes`; `register_node_body`, `update_node_body` (a key change
included), `remove_node_body` and `claim_node_body` build the bodies. ML-DSA-44 keys are data: this
package does not sign with them, so such a node's proof must be made elsewhere.

A node's name (`ZNK_...`) is not an account: as recipient, escrow approver or any other account it is a
usage error on every chain ([`../spec/addresses.md`](../spec/addresses.md) 3). In the library
`zbc.parse_account` reads an account and refuses such a name, and the escrow and body builders use it;
`zbc.parse_address` is the plain decoder, for display and look-ups. Take a recipient's bytes from the first.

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
zbc/ed25519.py      Ed25519 on Python integers
zbc/encoding.py     base32, base58/base58check, bech32/bech32m, SS58
zbc/address.py      account types, ZBC_/ZBQ_/ZNK_/ZBS_ text form, parse_address and parse_account for every supported chain
zbc/keys.py         seed -> key pair; BIP-39 + SLIP-10 wallets (zbc/bip39_words.py)
zbc/message.py      ZBC-MSG-v2 (chain-bound); ZBC-MSG-v1 verified until 2026-12-01
zbc/transaction.py  envelope, escrow block, digest, signature, hash, submit payload
zbc/body.py         the data-driven body serialiser; zbc/custom.py the hand-written parts
zbc/commands.py     batches, vouchers, sender lists, blocking lines, escrow requests, sources, groups (../spec/commands.md)
zbc/helpers.py      the commands that send no transaction
zbc/node_key.py     typed node keys: hash, name, account, proof, bodies
zbc/api.py          the node/gateway client
zbc/cli.py          zbc-cli
zbc/_commands.py    the command table, generated from ../spec/transactions
tests/              the vector suite (unittest)
```

Ed25519 here is big-integer arithmetic: the scalar multiplication takes the same path for every
key, but Python integers are not constant time. Keep private keys on machines you trust, as with
any pure-Python signer.
