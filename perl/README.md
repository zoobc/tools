<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# Perl

One CPAN-style distribution, `ZBC`, on Perl 5.16 or newer with 64-bit integers (every stock build
of the last decade) and nothing beyond the core modules: SHA-256, SHA-512 and HMAC come from
`Digest::SHA`, HTTP from `HTTP::Tiny`, big numbers from `Math::BigInt`; JSON is written by `JSON::PP` and read by
`ZBC::JSON`, a strict reader of its own.
SHA3-256, BLAKE2b and Ed25519 are not on CPAN's core list, so they are written here in pure Perl
(`ZBC::SHA3`, `ZBC::Blake2b`, `ZBC::Ed25519`). It contains the library (keys, addresses, message
signing, the transaction envelope and chain-bound digest, every transaction body, the node client)
and `bin/zbc-cli`, the same command line as the C++ tools, with the same exit codes and JSON.

```
cd perl
prove -l t                        # every vector in ../spec/vectors through the library and, in-process, the CLI; a stand-in node on the loopback
perl bin/zbc-cli list
perl Makefile.PL && make && make test && make install   # installs ZBC::* and zbc-cli where this perl installs modules
```

`bin/zbc-cli` runs from a checkout without installing anything (it adds `../lib` to `@INC`).
`Math::BigInt::GMP` from CPAN, if present, is picked up automatically and makes signing several
times faster; the core `Math::BigInt::FastCalc` signs a transaction in about half a second.

## Use the command line

```
perl bin/zbc-cli send-zbc <64 hex key> ZBC_... 100000000 --api https://<gateway or node>
perl bin/zbc-cli send-zbc - ZBC_... 100000000 --genesis <64 hex> --timestamp 1700000000 --offline    # no node
printf '%s' '{"recipient":"ZBC_...","amount":100000000}' | ZBC_KEY=<64 hex> perl bin/zbc-cli send-zbc --json-input
perl bin/zbc-cli approve-escrow - 0 <escrowed tx hash>
perl bin/zbc-cli sign-message <64 hex key> "text" --genesis <64 hex>  # ZBC-MSG-v2, chain-bound (or --api a node)
perl bin/zbc-cli verify-message ZBC_... "text" <signature> --genesis <64 hex>   # exit 0 valid, 10 not; v1 is refused since 2026-12-01
perl bin/zbc-cli help send-zbc                                    # the fields of one command
perl bin/zbc-cli send-zbc --help                                  # options, environment, exit codes
```

Every member of the object that `--json-input` reads is taken or refused, never passed over: an unknown name, a member of
the wrong kind (`"offline": "true"`, `"message": 5`) or an escrow without an approver is a usage error, and nothing is
signed. An argument, or a text typed at a prompt, that is no UTF-8 is refused too.

The contract every command follows is [`../spec/cli-contract.md`](../spec/cli-contract.md). All
86 transaction commands of `../spec/transactions` are subcommands, and the ten commands of
`../spec/helpers.json` that send no transaction; `perl script/gen-commands.pl` embeds both into
`lib/ZBC/Commands.pm`, so a new type in the spec is a regeneration, not new code. The bodies a table
cannot say are in `lib/ZBC/Custom.pm` and `lib/ZBC/Builders.pm` ([`../spec/commands.md`](../spec/commands.md)),
the commands that send no transaction in `lib/ZBC/Helpers.pm`. `--encrypt` seals `--message` to a ZBC
recipient exactly as the C++ tools do (`../spec/signing.md` 8; X25519, HSalsa20, XSalsa20 and Poly1305 in
`ZBC::Encryption`, core modules only) and `zbc-cli decrypt-message <recipient key> <message_hex>` opens a
sealed field; in the library, `seal` and `open_sealed`.

### Keep the keys off the command line

A private key typed as an argument is visible to every user of the machine in the process list, and it stays in the
shell's history. Give the sender's key as `-` with `ZBC_KEY`; any other private key as `-` (one line of standard input)
or `@env` with the variable its command names (`ZBC_NODE_KEY`, `ZBC_NEW_NODE_KEY`, `ZBC_REGISTERED_KEY`; a voucher's QR
text: `ZBC_VOUCHER`; `update-node` reads its new key from the variable only when you write `@env`); or all of
them in the JSON of `--json-input`. No key on the command line, with both variables set from a file only you can read:

```
zbc-cli register-gateway - <gateway key> gw.example.org https://gw.example.org @env      # ZBC_KEY, ZBC_REGISTERED_KEY
```

No refusal repeats a typed value that may be a key: 48 or more hex characters in a row, or a whole value that is hex
but for one or two characters, are named by their length and not shown. At a terminal neither a private key nor a voucher's
QR text is shown while it is typed.

### Many payments, vouchers

```
zbc-cli send-zbc-batch - payments.csv                    # lines of recipient,amount; 25 payments per transaction, the fee per payment
zbc-cli voucher-create - 10 100000000 172800             # writes the ten QR texts to a file only you can read, before it signs
ZBC_VOUCHER='ZBCV1:...' zbc-cli voucher-claim @env ZBC_...
```

`payments.csv` may be a list a spreadsheet saved: a byte-order mark at its start and quotes around a field are taken off. The
whole file is checked before anything is signed, and a refusal names the line.

The file of `voucher-create` is the vouchers' money. Its name says what became of them: `.unconfirmed` until a node
took the transaction, `.refused` when it did not.

## Use the library

```perl
use ZBC::Keys qw(key_pair wallet_account);
use ZBC::Message qw(sign_message verify_message);
use ZBC::Transaction qw(sign_transaction send_zbc_body SEND_ZBC);
use ZBC::Address qw(parse_account);
use ZBC::Client;

my $kp = key_pair('<64 hex seed>');                     # $kp->address ZBC_, $kp->node_address ZNK_, $kp->account_bytes
my $acct = wallet_account('<12 or 24 words>', 0, '');   # m/44'/883'/0': $acct->seed, $acct->address, $acct->path

my $s = sign_message($kp->seed, 'hello', $genesis_hash); # ZBC-MSG-v2 (32-byte genesis): {address, digest, signature, genesis_hash, ...} as hex
verify_message($kp->address, 'hello', $s->{signature}, $genesis_hash); # 'ZBC-MSG-v2', 0 when invalid; v1 signatures are refused since 2026-12-01

my $client = ZBC::Client->new('https://<gateway>', 20);  # 20 seconds: the bound of each wait on the node, not of a whole call
my $ctx = $client->signing_rule;                        # ZBC::SigningContext (2, genesis) from /api/v1/node/info; dies when the node names no chain
my $tx = sign_transaction(SEND_ZBC, time, $kp, parse_account('ZBC_...')->bytes, 5000000, send_zbc_body(100000000), $ctx,
                          ZBC::Escrow->new(approver => 'ZBC_...', commission => 0, timeout => 1800000000, instruction => 'on delivery'));
unpack 'H*', $tx->hash;                                 # the transaction hash
$client->submit_or_die($tx->payload, unpack 'H*', $tx->hash);   # dies with a ZBC::Error carrying the contract's exit code; the answer must name the transaction
$client->status(unpack 'H*', $tx->hash);                # staging | mempool | confirmed | not_found
$client->account($kp->address);                         # balances
```

`--timeout` and the client's second argument bound each wait on the node (to connect, to send, for the next part of
its answer), not the whole call and not the whole command, which makes several calls. An answer is read up to
4 MiB (`ZBC::Client::ANSWER_LIMIT`); a longer one dies with a `ZBC::Error` of exit code 3. The node's URL is `http://`
or `https://` and nothing else, a redirect is an answer and is not followed, and an answer cut short or one that is
no JSON is no answer of a node. Over `https://` the server's certificate is always checked (`verify_SSL`, also on a Perl
whose `HTTP::Tiny` would not check it by default); `https://` needs `IO::Socket::SSL` and `Net::SSLeay`, which are not
core modules: without them an `https://` node cannot be reached (exit 3), and "nothing beyond the core modules" holds
for `http://` and for everything offline.

Offline signing takes `ZBC::SigningContext->of('<genesis hex>')` (or `'v1'`) instead of asking the
node. Every body of `../spec/transactions` is available through `ZBC::Body::build_body($def,
\%params, $kp)` with `ZBC::Commands::by_name('issue-token')` and friends; `multisig_address`,
`proof_of_ownership` (signed by the node key) and the custom builders in `ZBC::Custom` are public. `ZBC::Builders` has
the commands of [`../spec/commands.md`](../spec/commands.md): `build` (a `ZBC::Built`: type, recipient, body), `read_batch`
and `batch_body`, `voucher_qr`, `parse_voucher_qr` and `voucher_create_body`, `sender_entry`, `list_holder`,
`group_consent_digest`; `ZBC::Helpers` has `cancel_pending_digest` and `check_wallet_notice`; `ZBC::Client::judge_post`
says what a node's answer to a submission means. `ZBC::JSON::json_decode` reads every JSON text the tool takes: UTF-8 and
whole Unicode only, a whole number with all its digits, and `of_kinds` says whether a row holds what a node writes there. What
a command signs from a node's answer is of its kind, or it dies with exit code 1 and nothing is signed. Strings are bytes throughout: pass UTF-8 encoded text, as the command
line does.

`ZBC::Ed25519::verify` refuses a public key and an R of small order (`../spec/signing.md` 1a): ten encodings, compared
without the sign bit. `sign_transaction` refuses a node's own account (type 17) as recipient and as escrow approver.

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
`typed_node_keys($client->node_info, $client->fee_params)`
says which it is, or that it is not known.

In the library (`ZBC::NodeKeys`) `node_key_pair('ed25519:<64 hex>')` is the node as a sender and
`typed_proof_of_ownership` its proof; `node_key($typed)` gives any typed key's `hash`, `name`, `id` and
`account_bytes`; `register_node_body`, `update_node_body` (a key change included), `remove_node_body`
and `claim_node_body` build the bodies. ML-DSA-44 keys are data: this port does not sign with them, so such a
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
lib/ZBC/        SHA3, Blake2b, Ed25519, Encryption, Encoding, Bip39Words, Error, ExitCode, JSON (the one reader of JSON), Address, Keys, Message, Transaction,
                Commands (generated), Body, Custom, Client, CLI;  lib/ZBC.pm loads them all
                NodeKeys (typed node keys)
                Builders (batches, vouchers, sender lists, blocking lines, escrow requests, sources, groups: ../spec/commands.md)
                Helpers (the commands that send no transaction)
bin/zbc-cli     the command line;  script/gen-commands.pl  writes lib/ZBC/Commands.pm from ../spec/transactions and ../spec/helpers.json
t/vectors.t     the vector suite (prove -l t)
Makefile.PL     ExtUtils::MakeMaker: perl Makefile.PL && make test && make install
```

`ZBC::Ed25519` is a straightforward RFC 8032 implementation on `Math::BigInt`; it is not constant
time. Keep seeds on machines you trust, as with any scripting-language signer.
