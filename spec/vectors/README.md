<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# Test vectors

Every value here was printed by the C++ reference tools (`scripts/make-vectors.py` runs them;
nothing is computed by the script), with one exception: the `sealed` boxes of `encryption.json`
are produced by libsodium itself, the library the tools link, with a fixed ephemeral key, because
the tools draw a random one; the script then has the C++ tool open every one of them. `node-keys.json` is
made by `scripts/make-node-key-vectors.py` from the document, and `make-vectors.py` runs the C++ tools on it. Twenty values with
bare node keys, which the tools of 0.7.2 no longer build, are kept as they were; the script names each. Every port runs every file in its test suite; CI regenerates
the files from a fresh C++ build and fails if a byte differs (`.github/workflows/spec.yml`).

| File | What a port must reproduce |
|------|----------------------------|
| `keys.json` | seed → public key → `ZBC_` and `ZNK_` address; BIP-39 mnemonic (+ passphrase) → SLIP-10 `m/44'/883'/i'` accounts |
| `addresses.json` | for each input string: accepted or not, account type, full typed address bytes and `type_label` (the `recipient_type` the tools print, `../addresses.md` 3); `chain` entries use `--chain`; `account` false = the reader reads it, and it is refused wherever an account is asked (a node's name). `display` is what the C++ program `zbc-send` prints: a port prints an account as it was typed, and compares no `display` |
| `messages.json` | `ZBC-MSG-v2` sign and verify, `ZBC-MSG-v1` verify by the clock, including hex-byte messages, and `invalid` cases that must fail with the given exit code |
| `transactions.json` | the core set: `SendZBC` (plain, message, escrow, foreign recipient, signing v1, another genesis, large fee) and `ApprovalEscrow`; unsigned bytes, digest, signature, transaction bytes, hash and submit payload |
| `transactions-all.json` | one vector per command, from each `../transactions/*.json` example, plus three variants; the six commands whose description names another file are there |
| `commands.json` | runs of `zbc-cli` for the commands of `../commands.md`, with the files they read and the answers of a stand-in node (in an argument `{file:<name>}` is the path of a file of the case and `{dir}` an empty folder; `{times:<n>:<text>}`, on standard input too, is the text n times over): exit code, words, fields of the answer, what was submitted; `error_has`, words the refusal holds (what follows them is the tool's own); `stderr_has` and `stderr_lacks`, a word that must stand on standard error, or must not; `output_excludes`, texts that stand nowhere on standard output or standard error, in any letter case; `not_asked`, routes of the stand-in node no request may reach; `seconds_at_most`, the time within which the run ends, and `seconds_at_least`, the time it must take (one case: a wait of the default's 20 seconds). Run them with `scripts/check-commands-cli.py <zbc-cli>`, which also checks `voucher-create`, whose keys are random |
| `cli.json` | exit code and `error_class` of `zbc-cli` for a list of invocations, mostly wrong ones; `env`, when present, is set for the run (with `ZBC_KEY`, `ZBC_API`, `ZBC_TIMEOUT` and `ZOOBC_GENESIS_HASH` cleared first), and no string of `output_excludes` (private keys, and other typed texts that may be one) may appear on stdout or stderr; `error_has`, words the error holds |
| `node-keys.json` | typed node keys (`../node-keys.md`): key hash, name, account, typed signature, proof of ownership, bodies, whole transactions, what must be refused (a node's name where an account is asked included), `cli` cases; the ML-DSA-44 keys and signatures in it are data |
| `encryption.json` | sealed messages (`signing.md` 8): Ed25519 → X25519 key conversion; sealed boxes built with a given ephemeral key, to reproduce byte for byte; fields sealed by the C++ tool with a random key, to open; `invalid` cases with their exit code |

Conventions: hex is lower case; `key` is the 32-byte seed; `params` are the command-line strings
in `../transactions` order after the key; `genesis` is the chain the transaction was signed for
(`"v1"` = legacy bare digest); `fee` and `timestamp` are the envelope values. Node-registration
vectors record the `reference_block` their proof of ownership used (a stand-in node served it),
and the claim-node vectors the `node_registry` (`GET /api/v1/nodes`) their recipient and message
came from (`../transactions/claim-node.json` notes).
The `send-zbc/plain`, `message`, `escrow` and `large-fee` vectors are the same cases the node
repository recorded against the live devnet (genesis `cf30b4a8…`), so they are known to be
accepted by a chain.

Regenerate: build `cpp/`, then `python3 scripts/make-vectors.py`. Check: add `--check`.
`node-keys.json`: `python3 scripts/make-node-key-vectors.py --check` (needs libsodium only).
