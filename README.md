# ZooBC tools

Command-line tools for the ZooBC blockchain: one small program per transaction type, plus
`zbc-cli`, which bundles them all under one command. The same tools are provided in several
languages and kept in step by one shared specification and one set of test vectors.

The tools talk to a ZooBC node or gateway over its public HTTP API only. They are not the node.
The node has its own repository and its own licence (the ZooBC Source License). These tools are
MIT licensed, so you can build them into your own software, commercial or not, without asking.

## Layout

```
spec/       the contract, independent of language: transaction formats, signing, addresses,
            the HTTP calls used, the command-line contract (exit codes, options, JSON output),
            and vectors/ with golden test vectors every implementation must pass
cpp/        C++ implementation: libzbc (keys, addresses, serialisation, signing, HTTP client),
            one program per transaction, and zbc-cli
ts/         TypeScript: one npm package for Node and the browser, no runtime dependencies, with zbc-cli
js/         the TypeScript package bundled into one dependency-free file for a <script> tag
py/         Python: one pip package on the standard library only, with zbc-cli
scripts/    the generators that write spec/transactions and spec/vectors from the C++ tools
go/         Go: one module on the standard library, package zbc, cmd/zbc-cli and cmd/zbc-* (one per transaction)
rust/       Rust: one Cargo workspace, the zbc crate, zbc-cli and one binary per transaction
kotlin/     Kotlin: one Gradle project, a JVM/Android library usable from Java, with zbc-cli
swift/      Swift: one package for iOS, macOS and Linux, the ZBC library and zbc-cli
php/        PHP: one Composer package on PHP's own sodium/hash extensions, with zbc-cli
perl/       Perl: one CPAN-style distribution on core modules only (SHA3, BLAKE2b and Ed25519 in pure Perl), with zbc-cli
```

Language first, because each language has its own build system and package registry. What keeps
the implementations identical is `spec/vectors`: every language runs the same vectors in CI, and a
single differing byte fails the build.

## Status

The C++ tools are here and build on Linux and macOS (see `cpp/README.md`). The TypeScript
package with its drop-in JavaScript build (`ts/README.md`, `js/README.md`), the Python package
(`py/README.md`), the Go module (`go/README.md`), the Rust workspace (`rust/README.md`), the
Kotlin/JVM library (`kotlin/README.md`), the Swift package (`swift/README.md`), the PHP package
(`php/README.md`) and the Perl distribution (`perl/README.md`) are here too, `--encrypt` included.
Every language of [ROADMAP.md](ROADMAP.md) is published.

Every language follows node release 0.7.3 and passes the same vectors.

### Which chain a tool signs for

A signature is good on one chain only. To sign for a chain you name yourself, whatever the node says, give its genesis hash:
`--genesis <64 hex>` or `ZOOBC_GENESIS_HASH`. Every command that signs a transaction or a message takes it, in every language
(`zbc-multisig-offline` calls it `--genesis-hash`). Without it:

- **The C++ tools** ask the node or gateway which chain it serves and sign only when they know that chain: one they were built
  with, or one you add with `ZBC_KNOWN_CHAINS=<name>=<64 hex>`. For any other chain they sign nothing (exit 2) and print its
  genesis hash. `--network <name>` names a known chain, and `ZBC_KNOWN_CHAINS` comes before the built-in list. When the node
  answers and serves another chain than the name stands for, as after a restart of a test network, nothing is signed (exit 2)
  and both hashes are printed. When the node does not answer, or with `--offline`, the name alone decides.
- **The other languages** sign for whatever chain the node or gateway names. They have no list of known chains and no
  `--network`, and online they send without printing which chain it was. Their libraries do the same when you take the signing rule from
  the node. So give `--genesis` whenever the node is not your own, and always when real value moves.

Take a genesis hash from somebody you trust, or compare it at more than one node.

| Tool | C++ | TypeScript / JS | Python | Go | Rust | Kotlin | Swift | PHP | Perl |
|------|-----|-----------------|--------|----|------|--------|-------|-----|------|
| zbc-cli (all transactions) | done | done (86 commands, generated from the spec) | done (86 commands, generated from the spec) | done (86 commands, generated from the spec) | done (86 commands, generated from the spec) | done (86 commands, generated from the spec) | done (86 commands, generated from the spec) | done (86 commands, generated from the spec) | done (86 commands, generated from the spec) |
| one program per transaction | done (48 of the 61 programs; the others are `zbc-cli`, `zbc-multisig-offline` and 11 for keys and addresses) | n/a, one command | n/a, one command | done (48, generated) | done (48, generated) | n/a, one command (done) | n/a (done, one command) | n/a, one command (done) | n/a, one command (done) |
| key and address generators | done | done (library and `zbc-cli`; no separate generator programs) | done (library) | done (library) | done (library) | done (library) | done (library) | done (library) | done (library) |
| zbc-multisig-offline: N-of-M multisig, prepare / sign offline per participant / combine / submit ([docs](docs/MULTISIG_OFFLINE.md)) | done | not yet | not yet | not yet | not yet | not yet | not yet | not yet | not yet |
| follows node release 0.7.3 and passes every vector in `spec/vectors` in CI | done | done | done | done | done | done | done | done | done |

### Not in the ports

What only the C++ tools do:

| Command or option | Why |
|---|---|
| `archival-compare` | compares the archives of two nodes; a node keeper's check that needs nothing of a library |
| `prove-tx` | checks a piece of an archived snapshot against the root several nodes attest; it needs the node's own snapshot code |
| `--unsigned`, `sign-tx`, `submit`, `zbc-multisig-offline` | signing on a machine without a network has its own file format, and one implementation of it |
| `--network`, `ZBC_KNOWN_CHAINS`, and the refusal of a chain that is not known | the ports sign for the chain the node names, or for the one given with `--genesis` ([above](#which-chain-a-tool-signs-for)) |
| `update-node` that raises a stake with the node's `ZNK_` name alone | the ports ask for the node's proof line or its key |
| `--expiry`, `--survival` and the `survival` parameters of the token commands | envelope versions 2 and 3; the ports write version 1, which stays valid |
| `channel` of `app-create`; `value_b64` and `self` of the dataset commands; `activation_wait` of `register-release`; `escrowed_bytes` and the words approve, reject, expire of `approve-escrow` | forms of a parameter the ports do not read; they take the plain one |
| `--block-height`, `--block-hash`, `--node-owner`, a node key as `@<file>` | the ports ask the node for these, or read the key from standard input or the environment |
| signing with an ML-DSA-44 node key | the ports take the proof line the node's installer writes |

## Two layouts of a node's key

A chain with typed node keys names its nodes by the hash of a typed key (Ed25519 or
ML-DSA-44); earlier chains by the Ed25519 public key. Every port supports both, and the caller
chooses: a node key given as 64 hex means the earlier layout, as always, and `ed25519:<64 hex>`
the typed one. When a node is asked, a key in the layout its chain does not have is refused. Which
layout a chain has is read from what its node answers, never from a version number.

The C++ tools in `cpp/` are those of node release 0.7.3: they build typed node keys only and sign
with both key types. The other ports sign with Ed25519. For an ML-DSA-44 node they take the proof
line `ZBCNODE1:...` that the node's installer writes: with it they register, update, claim and
remove such a node, and `update-node` changes a node's key to or from ML-DSA-44. The rules are in
[`spec/node-keys.md`](spec/node-keys.md).

From node release 0.7.3 an account can be a quantum account: its address begins with `ZBQ_` (account type 18) and it signs with
Ed25519 and ML-DSA-44 together. Every port reads such an address and pays it. The C++ tools also make one
(`zbc-wallet-gen --quantum`) and sign for it (`zbc-send --quantum`, `zbc-token-transfer --quantum`); the other ports do not sign
for it. The address and its checksum are in [`spec/addresses.md`](spec/addresses.md) 2a.

`register-gateway` and `register-relay` carry the registered key's proof in every port (rule
`registry_key_proof_of_possession`, `spec/node-keys.md` 10).

## Install

From the registries, once a release is published (see `docs/PUBLISHING.md`): `npm install @zoobc/tools`,
`pip install zbc-tools`, `cargo add zbc` / `cargo install zbc-cli`, `foundation.zoobc:zbc` from Maven
Central, `cpanm ZBC`, `composer require zoobc/zbc-tools`. Without a registry: `go get
github.com/zoobc/tools/go@v0.1.0`, `.package(url: "https://github.com/zoobc/tools.git", from: "0.1.0")`
in a Package.swift, or the packages attached to each GitHub release, which include a self-contained
`zbc-cli-macos-arm64` that needs only `chmod +x`. Or a checkout of this repository
(every port's README says how to build and run from it).

## Command-line contract

Every tool prints one JSON object on stdout and uses the same exit codes, options and
environment variables. The contract is in [`spec/cli-contract.md`](spec/cli-contract.md).

## Links

- Project site: https://zoobc.com
- ZooBC Foundation: https://zoobc.foundation
- This repository: https://github.com/zoobc/tools
- Contact: info@zoobc.foundation

## Licence

MIT. See [LICENSE](LICENSE). Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci.
