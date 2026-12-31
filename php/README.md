<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# PHP

One Composer package, `zoobc/zbc-tools` (namespace `Zoobc\Zbc`), on PHP 8.1 or newer with the
`sodium`, `hash`, `json` and `mbstring` extensions: Ed25519 and BLAKE2b come from sodium,
SHA3-256, SHA-512, HMAC and PBKDF2 from `hash`; HTTP is the port's own client over a stream socket
(`openssl` for https), which follows no redirect and reads an answer up to 4 MiB. No Composer
dependencies. It contains the library (keys, addresses, message signing, the transaction envelope
and chain-bound digest, every transaction body, the node client) and `bin/zbc-cli`, for node release 0.7.2.

```
cd php
php tests/run.php                  # every vector in ../spec/vectors through the library and the CLI, and stand-in nodes on 127.0.0.1 (no framework needed)
php bin/zbc-cli list
composer install && composer test  # the same, through Composer's autoloader
```

`bin/zbc-cli` runs from a checkout without Composer (it falls back to a PSR-4 autoloader over
`src/`); in a Composer project it is installed as `vendor/bin/zbc-cli`.

## Use the command line

```
php bin/zbc-cli send-zbc <64 hex key> ZBC_... 100000000 --api https://<gateway or node>
php bin/zbc-cli send-zbc - ZBC_... 100000000 --genesis <64 hex> --timestamp 1700000000 --offline    # no node
printf '%s' '{"recipient":"ZBC_...","amount":100000000}' | ZBC_KEY=<64 hex> php bin/zbc-cli send-zbc --json-input
php bin/zbc-cli approve-escrow - 0 <escrowed tx hash>
php bin/zbc-cli sign-message <64 hex key> "text" --genesis <64 hex>  # ZBC-MSG-v2, chain-bound (or --api a node)
php bin/zbc-cli verify-message ZBC_... "text" <signature> --genesis <64 hex>   # exit 0 valid, 10 not; v1 is refused since 2026-12-01
php bin/zbc-cli help send-zbc                                    # the fields of one command
php bin/zbc-cli send-zbc --help                                  # options, environment, exit codes
```

The contract every command follows is [`../spec/cli-contract.md`](../spec/cli-contract.md). All
86 transaction commands of `../spec/transactions` are subcommands, and the 10 commands of `../spec/helpers.json`
that send no transaction; `php bin/gen-commands.php` embeds both into `src/commands_gen.php`. The bodies a table
cannot say are in `src/Custom.php` and `src/Commands.php` ([`../spec/commands.md`](../spec/commands.md)), the
commands that send no transaction in `src/Helpers.php`. `--encrypt` seals `--message` to a ZBC recipient exactly as the C++ tools do (`../spec/signing.md` 8; it is
ext-sodium's own sealed box, in `src/Encryption.php`) and `zbc-cli decrypt-message <recipient key> <message_hex>`
opens a sealed field; in the library, `Encryption::seal` and `Encryption::openSealed`.

Every member of the object of `--json-input` is read or refused, never passed over (`../spec/cli-contract.md` 1): a
parameter is a text or a whole number, `offline`, `hex` and `verbose` are `true` or `false`, `escrow` is an object with
an approver, and a name the command does not know is a usage error. An option such as `--encrypt`, `--chain` or
`--genesis` is typed on the command line. An empty text in the place of a parameter that has a default is the default.
What a description says of a parameter's bounds (`min`, `max`, `min_bytes`, `max_bytes`, `not_zero`, `zbc_only`) is
checked in one place, `Body::validateParam`, before anything is asked or signed.

### Keep the keys off the command line

A private key typed as an argument is visible to every user of the machine in the process list, and it stays in the
shell's history. Give the sender's key as `-` with `ZBC_KEY`; any other private key as `-` (one line of standard input)
or `@env` with the variable its command names (`ZBC_NODE_KEY`, `ZBC_NEW_NODE_KEY`, `ZBC_REGISTERED_KEY`; a voucher's QR text: `ZBC_VOUCHER`; `update-node` reads its new key from the variable only when you write `@env`); or all of
them in the JSON of `--json-input`. No key on the command line, with both variables set from a file only you can read:

```
zbc-cli register-gateway - <gateway key> gw.example.org https://gw.example.org @env      # ZBC_KEY, ZBC_REGISTERED_KEY
```

At a terminal a key or a voucher's QR text, given as `-` or asked for by `--verbose`, is read without echo: one command of
the shell switches the echo off (`stty -echo`), reads the line and sets the terminal back, also when the run is interrupted
there; no extension is needed. Where the echo cannot be switched off (no `stty`, or a PHP whose `disable_functions` names
`shell_exec`) it is not read from the terminal at all, exit 2: give it with its variable and `@env`, or from a pipe.

### Many payments, vouchers

```
zbc-cli send-zbc-batch - payments.csv                    # lines of recipient,amount; 25 payments per transaction, the fee per payment
zbc-cli voucher-create - 10 100000000 172800             # writes the ten QR texts to a file only you can read, before it signs
ZBC_VOUCHER='ZBCV1:...' zbc-cli voucher-claim @env ZBC_...
```

A list saved by a spreadsheet is read as it is: a byte-order mark at the start of the file and one pair of double quotes
around a field are taken off. A line that is refused names its number; nothing of it is repeated that may be a private key,
also not one that a blank parts in two. The fee is for each line: one that, times the lines of a transaction, is more than
9223372036854775807 is refused before a node is asked.

The file of `voucher-create` is the vouchers' money. Its name says what became of them: `.unconfirmed` until a node
took the transaction, `.refused` when it did not.

## Use the library

```php
use Zoobc\Zbc\{KeyPair, Wallet, Message, Transaction, SigningContext, Escrow, Address, Client};

$kp = KeyPair::fromHex('<64 hex seed>');                 // $kp->address() ZBC_, $kp->nodeAddress() ZNK_, $kp->accountBytes()
[$acct, $path] = Wallet::account('<12 or 24 words>', 0); // m/44'/883'/0'

$s = Message::sign($kp, 'hello', $genesisHash);          // ZBC-MSG-v2 (32-byte genesis): address, digest, signature, genesis_hash
Message::verify($kp->address(), 'hello', hex2bin($s['signature']), $genesisHash);   // 'ZBC-MSG-v2', null when invalid (a v1 signature: null since 2026-12-01)

$client = new Client('https://<gateway>', 20);
$ctx = $client->signingRule();                           // SigningContext(2, genesis) from /api/v1/node/info
$tx = Transaction::sign(Transaction::SEND_ZBC, time(), $kp, Address::parseAccount('ZBC_...')->bytes(), 5000000,
    Transaction::sendZbcBody(100000000), $ctx, new Escrow('ZBC_...', 0, 1800000000, 'on delivery'));
bin2hex($tx->hash);                                      // the transaction hash
$client->submitOrRaise($tx->payload, bin2hex($tx->hash)); // throws ToolError with the contract's exit code and, in ->extra, the outcome
$client->status(bin2hex($tx->hash));                     // where the transaction is: staging, mempool, confirmed or not found
$client->account($kp->address());                        // balances
```

Offline signing takes `SigningContext::of('<genesis hex>')` (or `'v1'`) instead of asking the
node. Every body of `../spec/transactions` is available through `Body::build($def, $params,
$ctx)` with `Spec::command('issue-token')` and friends; `Commands::build` gives type, recipient and body of the
commands whose body a table cannot say, `Commands::readBatch` and `Commands::batchBody` the batches,
`Helpers::run` the commands that send nothing. `Transaction::sign` refuses a node's own account (type 17) as
recipient or escrow approver, and `KeyPair::verify` a public key or an R of small order (`../spec/signing.md` 1a).

A node's answer, and the object of `--json-input`, is read by `Json::decode`: objects as `stdClass` (so `{}` and `[]`
stay what they were), and a whole number beyond PHP's 64 bits with a sign as a `BigNumber` that keeps its digits
(`Json::str`, `Json::compare`, `Json::sum` work on both), so an amount or an id above 2^63 is never a float.
What a command signs from a node's answer is of its kind or nothing is signed (`../spec/commands.md`, the preface):
`Commands::ofKinds` says whether the members of an answer are texts, JSON integers of 64 bits and booleans as named,
`Commands::namedFee` reads the fee a node names for a claim or a reply, `Commands::answeredHolder` the account a list
belongs to; anything else is a `ToolError` with exit code 1. A length is never cut: `Encoding::len8` and `Encoding::len16`
refuse more than 255 and 65535 bytes, `Encoding::le16` and `Encoding::le32` a number that does not fit.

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
`NodeKeys::typedNodeKeys($client->nodeInfo(), $client->feeParams())`
says which it is, or that it is not known.

In the library `NodeKeys::keyPair('ed25519:<64 hex>')` is the node as a sender and
`NodeKeys::proofOfOwnership` its proof; `new NodeKey($typed)` gives any typed key's `hash()`, `name()`,
`id()` and `accountBytes()`; `NodeKeys::registerBody`, `updateBody` (a key change included),
`removeBody` and `claimBody` build the bodies. ML-DSA-44 keys are data: this port does not sign with them, so such a
node's proof must be made elsewhere.

A node's name (`ZNK_...`) is not an account: as recipient, escrow approver or any other account it is a
usage error on every chain ([`../spec/addresses.md`](../spec/addresses.md) 3). In the library
`Address::parseAccount` reads an account and refuses such a name, and the escrow and body builders use it;
`Address::parse` is the plain decoder, for display and look-ups. Take a recipient's bytes from the first.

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
src/            one class per file (PSR-4): Encoding, Bip39Words, ExitCode, ToolError (NoChainNamed, AnswerTooLong, NodeAccountError),
                Address, ParsedAddress, KeyPair, Wallet, Message, Encryption, Escrow, SigningContext, SignedTransaction, Transaction,
                Spec, commands_gen.php (generated), Body, BodyContext, Custom, CustomInput, Commands, Built, BatchAction, VoucherFile,
                Helpers, ReferenceBlock, NodeKey, NodeKeys, NodeProof, Json, BigNumber, Typed, Files, Terminal, Client, Reply, Cli,
                Options, Io
bin/zbc-cli     the command line;  bin/gen-commands.php  writes src/commands_gen.php from ../spec/transactions and ../spec/helpers.json
tests/run.php   the suite;  tests/standin.php  the stand-in node it starts on 127.0.0.1
```
