<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# Transaction descriptions

One JSON file per transaction type, written from the C++ reference (`cpp/cmd/zoobc-cli.cpp`
builders; the standalone tools in `cpp/cmd/` for the five commands `zbc-cli` does not have).
Ports generate their serialisers and `zbc-cli` subcommands from these files; the vector for
each file's `example` is in `../vectors/transactions-all.json`, produced by running the C++
tools, so a generated serialiser is checked against the reference on every type.
`index.json` lists them all with the encoding and parameter-kind vocabularies.

`scripts/write-spec-transactions.py` writes these files from its table; edit the table, not
the JSON.

## Fields of one description

| Key | Meaning |
|-----|---------|
| `name`, `type` | the node's name and numeric code of the transaction type |
| `command` | the `zbc-cli` subcommand; for the five standalone-only commands, the name a port uses for its subcommand |
| `binary` | the single-purpose C++ program, or `null` when only `zbc-cli` has it |
| `description` | one sentence |
| `sender_key` | the name of the first parameter (the signing key). `ZBC_KEY` applies only when it is `sender_privkey` |
| `recipient` | `required` when the envelope's recipient is the `recipient` parameter, read with `--chain`; `from:<parameter>` when it is another parameter's account, read without `--chain` (`from:proposed_sender` in escrow-request); else `none` (some commands fill it themselves: see their `notes`) |
| `options` | options that apply: the envelope's `message`, `encrypt`, `escrow`, `chain`, and the command's own (`private`, `allow`, `holder`, `request`, `qr-file`, `create-tx-id`, `test`, `node`), written here without the two dashes. A command without `message` refuses `--message` |
| `rules` | the chain rules the bytes depend on; the description is the form with each of them in force (`cli-contract.md` 9) |
| `vector` | optional: what the example's vector needs besides the parameters (`options`, `genesis`, `message`, `chain`, `key` = the signing key when it is not the vector wallet's); `file` = the example has no vector here, that file has the command's |
| `needs_node` | `true` when building the body needs a node (proof of ownership) even with `--genesis` |
| `custom` | `null` when the generic serialiser can produce the body from `body`; else a label for the hand-written part |
| `params` | the command-line parameters in order, key first: `name`, `kind` (see `index.json`), `required`, `default`, `help`, `min`/`max` when the reference refuses values outside a range (every whole number but an id has `min`, 0 or more: no number is negative, `cli-contract.md` 7; an id, kind `int64` without `min`, may be), `min_bytes`/`max_bytes` the bounds of a text's length in UTF-8 bytes (`min_bytes` also: an empty text is no way to ask for the default), `not_zero: true` when 0 is refused, `zbc_only: true` when only a `ZBC_` account is taken, `env` = the variable that holds a private key when it is not on the command line (`cli-contract.md` 1), and `list: true` when the parameter takes a comma-separated list of values of its kind |
| `body` | the body byte layout in order: `name`, `encoding` (see `index.json`), `from` (the parameter it is read from), and any of `size`, `value`, `when`, `computed` |
| `example` | parameter values (strings, as typed on the command line) that the vectors use |
| `notes` | differences between `zbc-cli` and the standalone binary, and other things a port must know |

### Private keys

Every parameter that holds a private key has the kind `privkey`, a list of keys included (the
multisig co-signers: `privkey` with `list: true`), so a tool that knows only the kind still
treats the value as secret. A tool never prints the value of a `privkey` parameter
(`cli-contract.md` section 4). The kind `voucher`, a voucher's QR text, holds one too and is treated the same.

### Body field modifiers

- `size`: fixed byte count for `hex`.
- An encoding with a length of one byte (`str8`) holds at most 255 bytes, one of two bytes (`str16`, `hex16`) at most 65535: more is a usage
  error, `<parameter> is longer than 65535 bytes`, never a length cut to its last bytes. A number that its field cannot hold (`u8`, `u16le`)
  is a usage error too, never cut.
- `value`: the bytes of a `literal`.
- `when`: the field is written only when the condition on a parameter holds, e.g. `token_id != 0`,
  `event_id != ''`.
- `computed`: prose for what a generic serialiser cannot derive; such a field, or the whole
  type when `custom` is set, needs a small hand-written function in every port (the proof of
  ownership, the multisig inner transaction and signatures, the settle vouchers, the fee-vote and
  heartbeat signatures). Everything else is data-driven.

### The labels of `custom`

`multisig`, `settle`, `key_proof` and the node registrations are described in the files' `notes`, `../signing.md` 6 and 7 and `../node-keys.md`.
`send_message`, `batch`, `voucher_create`, `voucher_claim`, `allowance_reply`, `sender_list`, `block_lines`, `transact_policy`, `decline`,
`fund_escrow_request`, `escrow_fact`, `outside_source` and `group_consent` are in `../commands.md`, by section.

`../helpers.json` describes the commands that send no transaction, with the same `params` and `options`; its `section` names the text.

## The envelope around the body

`signing.md` section 2. The body is field 8; `send-zbc`'s escrow terms and every type's
`--message` are envelope fields, not body fields, and apply as `options` says.
