<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# Rust

One Cargo workspace: the `zbc` crate is the library (keys, addresses, message signing, the
transaction envelope and chain-bound digest, every transaction body, the node client) and holds
the `zbc-cli` logic; the `zbc-cli` crate builds the combined command and one binary per
transaction, as the C++ tools have; `gen` writes the command table and those binaries' sources
from `../spec/transactions` and `../spec/helpers.json`. Rust 1.85 or newer. Dependencies: `sha3`, `sha2`, `hmac`,
`pbkdf2`, `blake2`, `ed25519-dalek`, `x25519-dalek`, `salsa20`, `crypto_secretbox`, `rand_core`, `hex`, `serde`,
`serde_json`, and for https `rustls` with `webpki-roots` (the HTTP exchange itself is in `zbc/src/api.rs`). `Cargo.lock` is committed: build with `--locked`.

```
cd rust
cargo test --locked                         # every vector in ../spec/vectors through the library and the CLI
cargo build --release --locked              # target/release/zbc-cli and the 48 zbc-* programs
cargo install --path zbc-cli                # onto ~/.cargo/bin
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
`../spec/helpers.json` that send no transaction (`zbc-cli list` names them all); the 48 that the C++ tools
also ship as single programs exist as binaries with the same names. `cargo run -p gen`
regenerates `zbc/src/commands_gen.rs` and `zbc-cli/src/bin/*.rs` from the spec. The bodies a table cannot
say are in `zbc/src/custom.rs` and `zbc/src/commands.rs` ([`../spec/commands.md`](../spec/commands.md)), the commands
that send no transaction in `zbc/src/helpers.rs`. `--encrypt` seals `--message` to a ZBC recipient exactly as the
C++ tools do (`../spec/signing.md` 8; x25519-dalek, salsa20 and crypto_secretbox in `zbc/src/encryption.rs`) and
`zbc-cli decrypt-message <recipient key> <message_hex>` opens a sealed field; in the crate, `seal` and `open_sealed`.

Every member of the object of `--json-input` is read or refused, never passed over: a member of another kind (`"offline": "true"`,
`"message": 5`, an `escrow` that is no object), a name the command does not know and an escrow without an approver are usage
errors, and nothing is signed. A parameter is a text or a whole number from -2^63 to 2^64 - 1. `--offline`, `--hex` and
`--verbose` that were typed stay, whatever the JSON says. An empty text in the place of a parameter that has a default is the
default, typed or in the JSON (not a multisig's `nonce`, which is refused when it is empty). The bounds a description holds
(`min`, `max`, `min_bytes`, `max_bytes`, `not_zero`, `zbc_only`) are checked before anything is asked of a node.

### Keep the keys off the command line

A private key typed as an argument is visible to every user of the machine in the process list, and it stays in the
shell's history. Give the sender's key as `-` with `ZBC_KEY`; any other private key as `-` (one line of standard input)
or `@env` with the variable its command names (`ZBC_NODE_KEY`, `ZBC_NEW_NODE_KEY`, `ZBC_REGISTERED_KEY`; a voucher's QR text: `ZBC_VOUCHER`; `update-node` reads its new key from the variable only when you write `@env`); or all of
them in the JSON of `--json-input`. At a terminal nothing of a private key or of a voucher's QR text is shown while it is
typed, for `-` and at a prompt of `--verbose` alike. No key on the command line, with both variables set from a file only you can read:

```
zbc-cli register-gateway - <gateway key> gw.example.org https://gw.example.org @env      # ZBC_KEY, ZBC_REGISTERED_KEY
```

An error never repeats a typed value that may be a key ([`../spec/cli-contract.md`](../spec/cli-contract.md) 4).

### Many payments, vouchers

```
zbc-cli send-zbc-batch - payments.csv                    # lines of recipient,amount; 25 payments per transaction, the fee per payment
zbc-cli voucher-create - 10 100000000 172800             # writes the ten QR texts to a file only you can read, before it signs
ZBC_VOUCHER='ZBCV1:...' zbc-cli voucher-claim @env ZBC_...
```

A list saved by a spreadsheet is read as it is: a byte-order mark at the start of the file is dropped, and one pair of
double quotes around a field. A line that is refused is named by its number; nothing of it is repeated when it may hold a
private key, also one with a blank in it. `--fee` is paid for each line: a fee that times the lines of a transaction is more
than 9223372036854775807 is refused before a node is asked.

What a command signs from a node's answer (a voucher, an allowance, an escrow request, the holder of a list) is of the kind
the node writes there, or nothing is signed: exit code 1, never a value cut to fit.

The file of `voucher-create` is the vouchers' money. Its name says what became of them: `.unconfirmed` until a node
took the transaction, `.refused` when it did not.

## Use the library

```rust
use zbc::*;

let kp = KeyPair::from_hex("<64 hex seed>")?;             // kp.address() ZBC_, kp.node_address() ZNK_, kp.account_bytes()
let (acct, path) = wallet_account("<12 or 24 words>", 0, "")?;   // m/44'/883'/0'

let s = sign_message(&kp, b"hello", &genesis_hash);        // ZBC-MSG-v2 (chain-bound): address, digest, signature
verify_message(&kp.address(), b"hello", &sig_bytes, Some(&genesis_hash)); // v2, then v1 until 2026-12-01

let client = Client::new("https://<gateway>", 20);         // 20 s: the bound of each wait on the node, not of a whole call
let ctx = client.signing_rule()?;                          // {2, genesis} from /api/v1/node/info; an error when the node names no chain
let tx = sign_transaction(&Unsigned {
    tx_type: transaction::SEND_ZBC, timestamp: now, sender: kp.account_bytes(),
    recipient: parse_account("ZBC_...", "", "recipient")?.bytes(), fee: 5_000_000, body: send_zbc_body(100_000_000),
    escrow: Some(Escrow { approver: "ZBC_...".into(), timeout: 1_800_000_000, instruction: "on delivery".into(), ..Default::default() }),
    message: Vec::new(), version: 1,
}, &kp, &ctx)?;
hex::encode(tx.hash);                                      // the transaction hash
client.submit_or_fail(&tx.payload, &hex::encode(tx.hash))?;   // ToolError carries the contract's exit code; the answer must name the transaction
client.status(&hex::encode(tx.hash))?;                     // staging | mempool | confirmed | not_found
client.account(&kp.address())?;                            // balances
```

`--timeout` and the client's time-out bound each wait on the node (to connect, to send, for the next part of its
answer), not the whole call and not the whole command, which makes several calls. An answer is read up to
4 MiB (`zbc::api::ANSWER_LIMIT`); a longer one is a `ToolError` with exit code 3. A redirect is never followed, and the
node's URL is `http://` or `https://` and nothing else (`node_url`). An answer that ends before the length it names, or in
chunks before its last chunk (inside a chunk too), was not received: exit code 3. A host name with characters outside ASCII
is given in its `xn--` form.

Offline: `SigningContext::of("<genesis hex>")` (or `"v1"`) instead of `signing_rule`. Every body
of `../spec/transactions` is available through `build_body(def, &params, &ctx)` with
`command("issue-token")` and friends; `multisig_address`, `multisig_participant_digest`, `proof_of_ownership` and the
custom builders are exported. `zbc::commands` has the builders of [`../spec/commands.md`](../spec/commands.md)
(`commands::build`, `read_batch` and `batch_body`, `voucher_create_body`, ...; `of_kinds`, `whole_of`, `named_fee` and
`answered_holder` read a node's answer and refuse a member of another kind); a field behind a length of one or two bytes is
refused when it is longer than the length can say (`body::length8`, `length16`), never cut; beside them the crate exports
`parse_account` (the account reader: roles `"recipient"`, `"approver"` or `""`), `sender_entry`,
`group_consent_digest`, `cancel_pending_digest`, `voucher_qr`, `check_wallet_notice`, `judge_post` (what a node's
answer to a submission means) and `ed25519_verify` (refuses a key or an R of small order,
[`../spec/signing.md`](../spec/signing.md) 1a).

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
`typed_node_keys(client.node_info()?.as_object().unwrap(), client.fee_params().as_ref())`
says which it is, or that it is not known.

In the library `KeyPair::from_node_key_text("ed25519:<64 hex>")` is the node as a sender and
`typed_proof_of_ownership` its proof; `NodeKey::from_typed` gives any typed key's `hash`, `name`, `id`
and `account_bytes`; `register_node_body`, `update_node_body` (a key change included),
`remove_node_body` and `claim_node_body` build the bodies. ML-DSA-44 keys are data: this port does not sign with them, so such a
node's proof must be made elsewhere.

A node's name (`ZNK_...`) is not an account: as recipient, escrow approver or any other account it is a
usage error on every chain ([`../spec/addresses.md`](../spec/addresses.md) 3). In the library
`parse_account` reads an account and refuses such a name, and the escrow and body builders use it;
`parse_address` is the plain decoder, for display and look-ups. Take a recipient's bytes from the first.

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
zbc/src/address.rs      account types, ZBC_/ZBQ_/ZNK_/ZBS_ text form, parse_address and parse_account for every supported chain
zbc/src/encoding.rs     base32, base58/base58check, bech32/bech32m, SS58
zbc/src/keys.rs         seed -> key pair; BIP-39 + SLIP-10 wallets (bip39_words.rs); ed25519_verify
zbc/src/message.rs      ZBC-MSG-v2 (chain-bound); ZBC-MSG-v1 verified until 2026-12-01
zbc/src/transaction.rs  envelope, escrow block, digest, signature, hash, submit payload
zbc/src/body.rs         the data-driven body serialiser; custom.rs the hand-written parts
zbc/src/commands.rs     batches, vouchers, sender lists, blocking lines, escrow requests, sources, groups (../spec/commands.md)
zbc/src/helpers.rs      the commands that send no transaction
zbc/src/node_key.rs     typed node keys: hash, name, account, proof, bodies
zbc/src/encryption.rs   --encrypt and decrypt-message
zbc/src/api.rs          the node/gateway client
zbc/src/errors.rs       exit codes, ToolError, what may be a key and is not repeated
zbc/src/cli.rs          zbc-cli
zbc/src/spec.rs         the command table; commands_gen.rs is generated from ../spec
zbc/tests/              the vector suite; its tests that need a node talk to a stand-in on 127.0.0.1
zbc-cli/tests/          zbc-cli on a pseudo-terminal: a key that is typed is not shown (Linux)
zbc-cli/src/            main.rs (the combined command) and bin/*.rs (one per program, generated)
gen/                    writes commands_gen.rs and zbc-cli/src/bin from ../spec/transactions and ../spec/helpers.json
```
