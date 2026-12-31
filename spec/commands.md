<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# Commands a table row cannot describe

`transactions/*.json` and `helpers.json` say a command's parameters, options and body. This document says the rest for
the commands whose `notes` or `section` point here: what a file looks like, what is asked of a node, the checks, and the
**exact words** of a refusal. Every refusal below is a usage error (exit 2) unless another code stands beside it.

`vectors/commands.json` has runs of the C++ tool for every section, against a stand-in node;
`scripts/check-commands-cli.py` replays them against a port. The words count wherever a case records them. For a
value outside `min`, `max`, `min_bytes`, `max_bytes` or `not_zero` of the table a port uses its own sentence.

Conventions: `‖` joins bytes; `u16le(5)` and the like as in `transactions/index.json`; `str8`, `str16`, `str32` = the
length in 1, 2 or 4 bytes, then the UTF-8 bytes. An account is its typed bytes (36 for a ZooBC account), in hex 72
characters. "Offline" is `--offline`. H, X, N in the words stand for a value.

Two rules hold everywhere here. A node's name (`ZNK_...`) is refused wherever an account is asked (`addresses.md` 3). And
a check that needs no node is made before a node is asked, and before anything is signed.

A route answered with anything but HTTP 200 is an error with the words given; where none are given they are
`the node answered HTTP N: <error>`, with exit 9 for 5xx, 7 for 404, 6 for the rest.

**What a command signs or shows from a node's answer is of the kind this page names, or nothing is signed.** A number
is a JSON integer from -2^63 to 2^63 - 1, never a text, a fraction or `true`; hex is a text of whole pairs; a member
that is not there counts as the section says. Anything else is exit 1, never a usage error and never a value cut to fit:
1.5 was signed as 1, and a voucher whose creation was no number was claimed as the voucher of transaction 0. (`null` in the place
of a member: absent or refused, as the port likes; a node writes none here.)

## 1. Small checks

- `swap-create`, `order-place`, `place-stop-order`: an `expiry` that is not 0 lies after the transaction's timestamp:
  `expiry E is not after the transaction's time T: it is a Unix time in seconds (for example now + 3600), 0 = until cancelled`.
  A market order (`order-place`, bit 0 of `flags` set) never rests, so its expiry is not checked.
- `dfs-create-file`, `dfs-update-file`, `dfs-delete-file`: `path must start with /`.
- `set-transact-policy`: `categories` is split at commas and each word trimmed. Nothing, `none` and `0` add nothing. The
  words are, from bit 0 up: payments, apps, tokens, exchange, data, escrow, node, bridge, governance. Another word:
  `unknown category 'X' (payments,apps,tokens,exchange,data,escrow,node,bridge,governance)`.
  The answer adds `mask` (number) and `refused` (list of the words given).
- A command whose `options` lack `message` refuses `--message`; the sentence is the port's own.
- `set-member-permissions`: a `spend_limit` above 0 with `period_blocks` 0 is refused, `period_blocks is required with a spend_limit`; with a
  limit of 0 the period is not looked at.
- A field behind a length of two bytes holds at most 65535 bytes: `<name> is longer than 65535 bytes`, for `symbol` and `name` of `issue-token`, `params_hex` of
  `app-create`, `move_hex` of `app-move`. It is never cut: 65536 bytes were signed as none, with the bytes behind the body.
- `escrow-request`: with `expiry` 0 or empty the request stays open for the blocks until `timeout`, by the machine's clock (not `--timestamp`):
  (`timeout` - now, at least 0) / 15, rounded up, at least 1. The answer names them in `expiry_blocks`; an `expiry` that is given is that number of blocks.
- `liquid-payment` streams ZBC, or the token that `--token <id>` names (`token_id` in the JSON); no other command takes `--token`.

## 2. `send-message`

Type 0, an empty body: the message in the envelope is all there is. Without a message, or with an empty one:
`send-message carries only its message: give --message <text> (--encrypt seals it to the recipient)`.

## 3. Batches: `send-zbc-batch`, `transfer-token-batch`

One file, many payments: a line is `recipient,amount`, or `token_id,recipient,amount`. A comma, a tab or a space
separates the fields and any number of them counts as one; a carriage return at the end of a line is dropped; blank
lines and lines that begin with `#` are skipped. The **whole file is read and checked before anything is signed**.

A list saved by a spreadsheet is read as it is: a byte-order mark (the three bytes `EF BB BF`) at the start of the file is dropped
before anything else, and after the fields are parted one pair of double quotes around a field of two characters or more is taken off
(`"250"` is `250`; `"1,000"` is two fields, neither of them whole, and is refused). A mark or a quote anywhere else stays in its field.

| What is wrong | Words |
|---|---|
| the file | `cannot read the file F` |
| the number of fields | `F line N: expected recipient,amount (K fields given)`, or `expected token_id,recipient,amount` |
| the recipient (read with `--chain`) | `F line N: invalid recipient R` |
| the amount is 0 | `F line N: amount must be > 0` |
| `token_id` 0 | `F line N: token_id 0 is ZBC: use send-zbc-batch` |
| an amount or id that is no whole number | `F line N: ` and the port's own words |
| more than 10000 lines | `F: more than 10000 lines; split the file` |
| no line | `F: no payments in the file`, `F: no transfers in the file` |

N counts every line of the file from 1. A line of the file counts as typed (`cli-contract.md` 4): what may be a private key in it, in
whatever column, is not repeated in the refusal. Cases: four "batch, ... the key is not repeated" in `vectors/commands.json`
(`output_excludes`).

**A key with a blank in it** (pasted from a wrapped line) is two fields, each too short to be known as a key. So a line that is refused,
for any reason of the table that names a line, is refused with these words alone when only its blanks and tabs break a run of hex
characters: when the longest run of 48 or more hex characters in the line without its blanks and tabs is longer than the longest such run
(0 when there is none) in the line as it stands (after the byte-order mark and the carriage return):

`F line N: expected recipient,amount; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row,
which may be a private key` (one line; for `transfer-token-batch` `expected token_id,recipient,amount; nothing ...`).

A line that is good stays good: an Ethereum address, a blank and an amount of nine digits are 49 hex characters in a row without the
blank, and nothing is refused for the run alone. Cases: four "batch, ... the line's number and its form alone" and "an Ethereum address, a blank
and a long amount: a good line".

The lines go out in order, 25 payments or 32 transfers in one transaction. The body is `u16le(count)` and per line
[`u64le(token_id)` ‖] `u8(length) ‖ recipient ‖ u64le(amount)`. The envelope has no recipient. All transactions have the
same timestamp and the same `--message`. **The fee is paid per line**: the default fee, or the fee given, times the
lines of the transaction. A fee, typed in any way or the default, that times those lines passes 9223372036854775807 is refused before a node is asked, exit 2:
`--fee F for each of the N lines of a transaction is more than 9223372036854775807, the most a fee can be: nothing was signed`, N the lines of the
fullest transaction (the file's, 25 or 32 at most). Cases: "batch, a fee that is more than 64 bits hold ...".

The transactions are sent one after the other. The first one that is not taken ends the run: the later ones are not sent. One answer:

```json
{"success": true, "command": "send-zbc-batch", "lines": 27, "lines_sent": 27, "transactions": [
  {"index": 1, "first_line": 1, "last_line": 25, "actions": 25, "total_amount": 325, "fee": 125000000, "transaction_hash": "...", "status": "submitted"}]}
```

`status` is `signed (offline)`, `submitted`, `refused`, `not sent` or `unknown (check /status)`. Offline, and when the
outcome is unknown, a row has `transaction_bytes` too (for an unknown outcome the C++ tools give `signed`, the whole submission, for their `submit`). The row that failed adds `exit_code`, `error_class` and `error`; the
answer then has `success` false and the same `exit_code` and `error_class`, which is the exit code of the run. A row that was never signed has no `fee` and no `transaction_hash`. A row
whose amounts add up to more than 9223372036854775807 has no `total_amount` (each line pays what it says; only the sum has no place).

**The outcome of a submission**, here and in section 4, is accepted, refused, not sent or unknown: `api.md` 2a.

## 4. Vouchers

A voucher is money held under a **claim key**, an Ed25519 key pair made for it. Its QR text is the private key:

```
ZBCV1:<first 8 hex of the chain's genesis hash>:<64 hex, the claim key's seed>      written in upper case, read in any case
```

Whoever has the text has the money. It is never printed, on no stream, and never taken from the command line.

### 4.1 `voucher-create`

Checks: `amount: a voucher holds at least 10000000 units (0.1 ZBC)`; for a token (`token_id` not 0)
`amount: a token voucher holds at least one step of its token` when the amount is not above 0; with `--genesis v1`
`a voucher's QR text names its chain: it needs the chain's genesis (a node, or --genesis <hex>)`.

1. Draw `count` seeds from the system's random source. Never a seed from anything else.
2. The file F = `--qr-file`, else `vouchers-<YYYYmmdd-HHMMSS, UTC>-<first 8 hex of the first claim key>.txt` in the
   current folder. When F exists, nothing is signed:
   `cannot write the vouchers' QR texts: F is there already (never overwritten): nothing was signed; name another place with --qr-file`.
3. Write `F.unconfirmed`, one line per voucher: QR text, tab, amount, tab, claim key (public, lower-case hex), newline. A **new** file
   (exclusive creation), readable and writable by its owner only (0600) from the moment it exists, and flushed to the
   disk, the folder too. When that fails nothing is signed:
   `cannot write the vouchers' QR texts to F.unconfirmed (a new file, owner-only): nothing was signed; name another place with --qr-file`.
4. Only then sign. Body: `u32le(lifetime_blocks) ‖ u16le(count) ‖` [`u64le(token_id)` when it is not 0 ‖] per voucher `claim key (32) ‖ u64le(amount)`. No recipient. The default fee is paid once per voucher; a fee given is the whole fee.
5. The outcome (section 3) names the file:

| Outcome | File | `qr_file_state` |
|---|---|---|
| accepted | `F` | `accepted` |
| refused | `F.refused` | `refused: not created; the keys of this refused attempt are kept in case the same signed transaction is sent again`; `qr_file_expires` = the timestamp and one hour, `YYYY-mm-dd HH:MM:SS UTC` (always there up to the year 9999; later, as far as the language's calendar goes, else left out) |
| offline, not sent, unknown | `F.unconfirmed` stays | `unconfirmed` |
| stopped before signing | removed; after an interrupt it may stay (its keys belong to no voucher) | |

Once the transaction is signed the file is never removed, also when the run is interrupted while the node is asked: the creation may be on its way.

Rename without replacing (a hard link to the new name, then remove the old one). When that fails after an acceptance the file stays as it is and the state is `accepted, not renamed`.

The answer adds `lifetime_blocks`, `token_id` (string), `vouchers` (list of `{claim_key, amount}`), `qr_file`, `qr_file_state`, also when
the submission failed. One line on standard error says where the file is.

### 4.2 `voucher-claim`

The first parameter is the QR text, a secret: `-`, `@env` or nothing with `ZBC_VOUCHER`, or the JSON of `--json-input`. On the command line it is refused:
`voucher_qr is a private key: it is never given on the command line, where the process list and the shell history show it; set ZBC_VOUCHER (and give @env, or nothing, in its place), pass - to read it from stdin, or give it in --json-input`.

In this order: `not a voucher's QR text (ZBCV1:<8 hex>:<64 hex>)`;
`voucher-claim asks the node for the voucher; it does not run --offline`; the receiver, read with `--chain`; the chain:
`this voucher is for another network (its chain's genesis begins X)`.

Then `GET /api/v1/vouchers/<claim key hex>?limit=1000`, and `&cursor=<next_cursor>` while the answer has one. Per
voucher: `create_tx_id` (string), `status`, `blocks_left`, `claimable`, `why_not`, `amount`, `claim_yield`, `claim_declare_fee`. The open ones
come first: without `--create-tx-id` stop at the page that has one that is not open (`status` `open` and `blocks_left` above 0);
with it, stop when that voucher was found; a hundred pages at most. A cursor holds only `0-9a-f.-`; anything else is exit 1.

Every voucher of the list is an object whose `create_tx_id` is a text with a whole number of 64 bits (it is signed), `status` and `why_not` texts,
`claimable` true or false, `blocks_left`, `amount` and `claim_yield` whole numbers. Anything else, exit 1:
`the node's answer about the voucher is not the expected JSON`, also for a voucher that `--create-tx-id` passes over. Cases: "voucher-claim, the node's ...".
`--create-tx-id` is compared as a text: `07` is not the voucher `7`.

| Answer | Exit | Words |
|---|---|---|
| 404 | 7 | `no voucher is held under this claim key (never made, or finished and forgotten)` |
| none claimable | 6 | `no voucher under this claim key can be claimed now (N listed; the first: W)`, W its `why_not`, else its `status` |
| the one named is not claimable | 6 | `the voucher cannot be claimed now: W`, or `... no voucher of that creation under this key` |

The voucher's key signs; the envelope's recipient is the receiver; the body is `u64le(create_tx_id)`; the fee is
`claim_declare_fee` unless one was given, and `claim_allowance` where a node names no `claim_declare_fee`. That fee is a whole number from 0 to 9223372036854775807, or exit 1 with the
words above; it has no ceiling of 5 ZBC as a price by size has, because it is only the most a block may take: a block takes a claim's minimum. The node's figure is not
looked at when a fee was given. A key can hold several vouchers: claim the first, and only when the node *refuses* it
(section 3) the next, until one is accepted. Any other outcome ends the run. The answer adds `claim_key`, `create_tx_id`,
`amount`, `yield`, `receiver` (as typed), `open_vouchers` (how many could be claimed) and `tried`, a list of `{create_tx_id, transaction_hash, refused}`. When one was accepted and more could be claimed, a line on standard error says how many: run the command again for the next.

## 5. `allowance-reply`

Offline: `allowance-reply asks the node for the allowance; it does not run --offline`. Else
`GET /api/v1/allowances/<offer_tx_id>?message_bytes=<n>`, n = the message's bytes, with `--encrypt` 52 more (0 without a message).
404, exit 7: `no reply allowance of this offer (never offered, or finished and forgotten)`. Another status, exit 9 for 5xx, else 6: `the node answered HTTP N for the allowance`.
An answer whose `giver` is no hex text, `can_reply` not true or false, `left` or `replies_left` no whole number, or `why_not` no text, exit 1: `the node's answer about the allowance is not the expected JSON`.
`can_reply` false or not there, exit 6: `the allowance cannot pay a reply now: <why_not>` (`unknown` without one).
The kinds come first, a `giver` that is not there or empty among them (exit 1, the words above), then `can_reply`, then the fee.

The envelope's recipient is `giver` (hex); the body is `u64le(offer_tx_id)`; the fee is `reply_minimum_fee` unless one was
given, by the rule of section 4.2 for the fee a node names (another kind of value, or none: exit 1 in the words above). The answer adds `offer_tx_id` (string), `left` and `replies_left`.

## 6. Escrow requests

### 6.1 `decline-escrow-request`

`target must be 'request' or 'escrow'`; `reason is longer than 512 bytes`; `invalid counterparty address`.
Body: `u64le(target_id) ‖ str16(reason)`, and one byte `01` for an escrow (nothing for a request).

The envelope's recipient is the other side, who is told. The answer adds `target_id` (string), `target`, `recipient` (hex, `""` when
empty) and, when it was left empty, `recipient_note`:

- a counterparty was given: that account; `-`: empty, `left empty on purpose: the other side is not told`;
- offline and none given: empty, `--offline: the other side is not told; name it as the counterparty to tell it`;
- else ask. For a request: `GET /api/v1/escrow_requests?address=<sender, 72 hex>`, the row whose `id_str` is the id, its
  `requester_address`. When there is none, and for an escrow: `GET /api/v1/transactions/<id>`, its `sender_account_address`
  (32 bytes = a ZooBC key: put `00000000` in front); for a request its `transaction_type` must be 260.
- the account found has bit 5 of `transact_policy` set (`GET /api/v1/accounts/<hex>`): empty,
  `left empty: H refuses escrow transactions (its transact policy, bit 5), and a decline naming it would be refused`.

When the other side cannot be learnt nothing is signed. The words, A = the advice at the end:

- `cannot reach the node at U to read request N (who to tell): A` (or `read escrow N`)
- `the node lists no open escrow request N of yours and answered HTTP S for its transaction (a node keeps a transaction for about a day): A`
- `transaction N on the node is not an escrow request: A` (or `not an escrowed transaction`)
- A for a request: `name the counterparty as the 5th argument: the requester's address, the account that sent escrow request N (its requester_address on /api/v1/escrow_requests?address=<you>), or '-' to leave it empty: it is then not told`
- A for an escrow: `name the counterparty as the 5th argument: the address of the escrowed transaction's sender (or '-' to leave it empty: it is then not told)`

### 6.2 `fund-escrow-request`

A SendZBC (type 1) whose recipient, amount and escrow terms are those of the request. `--escrow-*` given:
`--escrow-* options are not used: the request fixes the escrow terms`.

The request comes from `GET /api/v1/escrow_requests?address=<sender's ZBC_ address>`, or from `--request F`, a file that holds that
answer, its list, or one row: `--request: cannot read F`; `--request: F holds no escrow request (GET /api/v1/escrow_requests?address=ME)`.
Offline without it: `fund-escrow-request --offline: the request's terms come from a node; pass --request <file> holding its answer to GET /api/v1/escrow_requests?address=ME (or run it without --offline)`.

The row whose `id_str` is the id. None, exit 7: `no escrow request N names ME as the payer`. `status_name` not
`pending`, exit 6: `escrow request N is S, not pending`. Exit 1, `the node's escrow request N is incomplete`, unless
`requester_address` and `approver_address` are hex, `proposed_amount` is a whole number above 0, `commission` and `timeout` whole numbers from 0 (not there: 0),
`instruction_hex` the hex of UTF-8 bytes (empty: `instruction` counts) and `instruction` a text. The kinds are looked at before `status_name` is compared,
and a row out of `--request` gets the same words as a node's. A `requester_address` of 32 bytes is the ZooBC account of that key (`00000000` in front of it).
A request made by a node's own account (type 17) is refused as every such recipient is, exit 2.

Recipient = `requester_address`; body = `u64le(proposed_amount)`; escrow = `approver_address`, `commission`, `timeout`, the
instruction from `instruction_hex` (else `instruction`), and the request's id at the end of the escrow block (`signing.md` 3). In the submit
payload the `escrow` object adds `"multi_party": true` and `"escrow_request_id": "<id>"`. The answer adds
`escrow_request_id` (string), `amount`, `requester` (hex, as the node gave it).

## 7. `escrow-approve-when`

Body: `escrow_hash (32) ‖ u32le(until_height) ‖ u8(fact) ‖ fields`. An account field is `u8(length) ‖ typed bytes`.

| `fact` | u8 | Fields | From |
|---|---|---|---|
| `height` | 1 | `u32le(height)` | a |
| `event` | 2 | `str8(event id) ‖ str8(value)` | a, b |
| `app` | 3 | `u64le(app id) ‖` winner, one byte 00 for a draw | a, b |
| `payment` | 4 | `u64le(coin) ‖ u64le(least amount) ‖` payer `‖` payee | a, b, c, d |
| `escrow` | 5 | the other escrow's hash (32) | a |

First: `fact must be height, event, app, payment or escrow`; `invalid winner`, `invalid payer`, `invalid payee`;
`the other escrow's hash must be 64 hex characters`; of two parts that are wrong the earlier one is named (a before b). Then, each behind `ApproveEscrowWhen: `:
`until_height is the last block the trigger waits in, above 0`; `fact 1 names a height above 0`;
`fact 2: the event id is 1 to 128 bytes`; `fact 2: the value is at most 128 bytes`;
`fact 2: the event id and the value are printable ASCII (0x20-0x7e)`; `fact 4: the payment's least amount is above 0`;
`fact 5 names another escrow, not this one`. The answer adds `fact`, `until_height` and `body_hex`; it repeats none of a, b, c and d.

## 8. `declare-source`

Body: `str16(url) ‖ str8(pointer) ‖ u32le(first_height) ‖ u32le(interval) ‖ u16le(rounds) ‖ u8(0 number, 1 text) ‖ u8(decimals)`.

`form must be number or text`; then, each behind `DeclareSource: `, in this order:

- `the URL is 1 to 256 bytes`
- `the URL is https:// and a host name (lower-case letters, digits, '-', '.'; two labels or more, the last not all digits; no IP address, no port, no user part), then nothing or a path from '/' of printable ASCII without space or '#'`.
  The host is at most 253 characters; a label is 1 to 63 and neither begins nor ends with `-`; the path has no backslash either; a `?` right after the host is refused.
- `the JSON pointer is at most 128 bytes`; `the JSON pointer is empty (the whole document) or begins with '/', in printable ASCII`
- `rounds is 1 to 1000`; `the first round's height is above 0`; `one round has interval 0`; `the rounds are at least 4 blocks apart`;
  `the last round's height does not fit 4 bytes` (first_height + interval × (rounds − 1))
- `a number is rounded to 0 to 18 decimals`; `a text source has decimals 0`

The answer adds `body_hex`.

## 9. Account groups: `link-account`, `transfer-group-control`

The address that joins a group, or takes its control, consents with its own key:

```
digest = SHA3-256(tag ‖ genesis hash (32) ‖ u8(36) ‖ controller ‖ u8(36) ‖ second ‖ u32le(valid_until_height) ‖ u32le(link_seq))
tag    = "ZBC-GROUP-LINK" for link-account, "ZBC-GROUP-CONTROL" for transfer-group-control
body   = 01 ‖ u8(36) ‖ second ‖ u32le(valid_until_height) ‖ u32le(link_seq) ‖ 00 ‖ u16le(64) ‖ Ed25519(second's key, digest)
```

controller = the sender's account, second = the account of the second key. With `--genesis v1`:
`a group consent is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)`. The answer adds `member` (or
`new_controller`), the second account's `ZBC_` address; the key itself is never printed.

## 10. Sender lists

A list holds no address, only the hash that stands for one, on one chain:

```
entry(holder, sender) = SHA3-256("ZBC-SENDERS-1" ‖ genesis hash (32) ‖ u8(length) ‖ holder ‖ u8(length) ‖ sender)
```

A row is a dataset property of the holder: body `str32(property) ‖ str32(value)`, no recipient. Type 3 writes it, type 259 removes it.

| Command | Type | Property | Value |
|---|---|---|---|
| `sender-list-mode` accept, refuse | 3 | `senders:mode` | the word |
| `sender-list-mode` off | 259 | `senders:mode` | empty |
| `sender-list-add` | 3 | `senders:<list>:<entry, 64 lower-case hex>` | empty |
| `sender-list-remove` | 259 | the same | empty |

`the mode is accept, refuse or off`; `the list is accept or refuse`; `--holder is not an address`;
`not an address (any format the chain holds), nor a 64-hex entry: X`; with `--genesis v1`
`an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)`.

**Whose list.** The holder is `--holder`; else, online, the field `list_holder` (hex) of
`GET /api/v1/sender-list/entry?holder=<me>&sender=<me>` (me = the sender's 72 hex): a member of an account group writes the group's list; else, and offline,
the sender's own account, which is also the holder when the answer has no `list_holder` (a node without the member). A `list_holder` that is no hex of 1 to 255 bytes is no answer: exit 1, `the node's answer about the list is not the expected JSON`. A node that cannot answer stops the command: a row under the wrong holder does nothing and looks as if it did.
`sender-list-remove` takes the entry itself (64 lower-case hex) in place of the address; then no holder is needed or asked for.

The answer adds `list`, `entry`, `property` and `holder` (hex; absent when the entry was given), or `property` and `mode`. `sender` is the sender parameter as typed.

## 11. Blocking lines

`block-set` lines are `block|allow <kind> <who>`, `block-remove` lines `<kind> <who>`, separated by commas; empty parts are skipped. Body (type 66):
`u8(lines)` and per line `u8(op) ‖ u8(kind) ‖ u8(who) ‖` the 32-byte entry (section 10) when who is an account.

- op: 0 remove, 1 block, 2 allow. who: 0 `everybody`, 1 `me`, 2 an account (an address; in `block-remove` also its 64-hex entry).
- kind, from 0: everything, funds, tokens, messages, games, trading, records, escrows, requests, nodes, bridge, governance.

Words: `a line is "block|allow <kind|everything> <everybody|me|address>": P`;
`a removal is "<kind|everything> <everybody|me|address|64-hex entry>": P`;
`the kind is everything, funds, tokens, messages, games, trading, records, escrows, requests, nodes, bridge or governance: K`;
`not everybody, me, an address (any format the chain holds): W`, in block-remove `... the chain holds) nor a 64-hex entry: W`.
Then, over the whole body, i counted from 0:
`SetBlockLines: a body carries 1 to 32 lines, not N (rule block_lines)`;
`SetBlockLines: line i: an account cannot block itself from sending everything (rule block_lines)` (`me` with `everything`, in any op);
`SetBlockLines: line i: a line about the account's own sending only blocks (rule block_lines)` (`allow` with `me`);
`SetBlockLines: line i: the body already names this line (rule block_lines)` (the same kind and who, whatever the op).

P is the part between two commas as typed, spaces included. The holder is found as in section 10, once, and only when a line names an address.
**The default fee is paid once per line; a fee given is the whole fee.** The answer adds `lines`, a list of
`{op, kind, property}`: op `block`, `allow` or `remove`, property `block:<kind>:*`, `block:<kind>:me` or `block:<kind>:<entry>`.

## 12. Commands that send no transaction

Their parameters are in `helpers.json`. Exit 0 and one JSON object, unless said otherwise.

### 12.1 `registration-proof`

The holder of a gateway's or relay's key makes the key proof (`node-keys.md` 10) for a registration another account sends.
In this order: `kind must be gateway or relay, got "X"`; `owner: ...`; `domain length must be 1-256`; `url length must be 1-1024`;
`a gateway's registration names no gateway key: leave gateway_key empty`; `a relay's registration names the gateway it serves: give gateway_key`;
`the K key's private key signs the proof: set ZBC_REGISTERED_KEY or pass - to read it from stdin` (K = the kind); with `--genesis v1`
`the key proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1`.

Answer: `success`, `kind`, `tag`, `genesis_hash`, `owner`, `owner_account_hex`, `registered_key` (public), `signed_message_bytes` (a number), `proof`,
and `registration`, the fields the owner passes on: `gateway_key`, or `relay_key` and `gateway_key`, then `domain`, `url`, `key_proof`.

### 12.2 `sender-list-entry`, `block-entry`

The entry of section 10, worked out here: `holder`, `sender` (hex), `genesis_hash`, `entry`, and `accept_property` and
`refuse_property`, or `property` (`block:funds:<entry>`). `not an address: X`.

### 12.3 `sender-list-check`, `block-check`

`GET /api/v1/accounts/<recipient hex>/sender-list/check?sender=<hex>` and `.../block-lines/check?sender=<hex>&type=<number>`. The answer is
the node's. Exit 6 when `accepted` is not true, or `blocked` is true. `the type is a transaction type number`. Offline:
`<command> reads the node; it does not run --offline` (also for 12.4 and 12.5).

### 12.4 `sender-list-show`, `block-show`

`GET /api/v1/accounts/<hex>/sender-list?limit=2001`, or `/block-lines?limit=2000`; while the answer has a text in `next`, again with `&after=<next>`,
ten pages at most. The answer is the first page with the `entries` (or `lines`) of all pages and without `next`.
With and without `--test`, `entries` (or `lines`) is a list of objects whose `list` and `entry` (or `action`, `kind` and `who`), where they are there, are texts; `null` or not there is
no rows. Anything else in any page is no answer: exit 1, `the node's answer about the list is not the expected JSON`.

`--test F`: a file of addresses, one per line, blank lines and `#` lines skipped, spaces around them dropped (`--test: cannot read F`). The answer
adds `tested`: per address `{address, entry, on_accept_list, on_refuse_list}`, or for `block-show` `{address, entry, lines}` with `lines` the
matching rows as `"<action> <kind>"` (rows whose `who` is the entry). The entry is that of the `holder` the node names. A text that is no address gives `{address, "error": "not an address"}`. It needs the chain's genesis.

### 12.5 `storage-duty`

`GET /api/v1/storage/duty`, with `?node=<id or key hash>` when a node was named (an argument or `--node`; a `ZNK_` name is sent as its key hash).
`the node is named twice (an argument and --node)`; `--node must be a node id, its ZNK_ name or its key hash (64 hex): X`. The answer is the node's.

### 12.6 `cancel-pending`

One node forgets a transaction of yours that is not in a block yet. Other nodes may hold it still: this is no way to take a payment back.

```
digest = SHA3-256("ZBC-CANCEL-v2" ‖ genesis hash (32) ‖ transaction hash (32) ‖ u64le(timestamp))        signed by the transaction's sender
DELETE /api/v1/transactions/pending/<hash>      {"signature": "<hex>", "timestamp": <the same number>}
```

A private key that is none, and `transaction hash must be 64 hex characters`: exit 2 like every usage error; offline
`cancel-pending asks a node to drop a transaction it holds, so it does not run --offline: run it without --offline, against the node that holds the transaction`;
with `--genesis v1` `the cancel request is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)`.
HTTP 200 exits 0, 404 7, 403 10, 5xx 9, anything else 6. The answer is the node's object and `http_code`, `timestamp`, `digest`, `signature`.

**HTTP 405** is what a gateway answers: it passes only GET and POST, and the transaction is held by a node, not by it. The exit code stays 6;
the answer has one more field, `hint`, and without JSON output the same words stand on standard error after `Hint: `:
`this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080`.

### 12.7 `verify-wallet-notice`

Checks the update notice of the wallet as a node gave it; asks nothing. `publisher` is pinned by the caller, never taken from the answer.
`cannot read the answer file F`; more than 16 MiB is refused.

The file is one row (`{"found": true, "setter", "recipient", "property", "value", "height"}`, or `{"found": false}`) or a list `{"datasets": [rows]}`. A single row must be
set by the publisher on itself. In a list only rows of property `wallet.release` set by the publisher count, and of them the **highest
height**: when that one is broken the notice is refused, never an older one taken; two different values at that height are refused.
A row whose `height` is no whole number from 0 to 2^63 - 1 does not count, as if it were not there. The value is JSON:

| Member | Must be |
|---|---|
| `version` | 1 to 32 of `A-Z a-z 0-9 . _ -`, beginning with a letter or digit |
| `sha256` | 64 hex |
| `url` | `https://`, a host, no `@` before the path, at most 512 characters, printable ASCII without quotes, backslash, `<`, `>`, backtick |
| `published` | Unix seconds above 0, below 100000000000 (else milliseconds), at most 600 s ahead of the clock |
| `sig` | 128 hex: Ed25519 of the publisher over `ZBC-UPDATE-NOTICE-v1\|<version>\|<sha256, lower case>\|<url>\|<published>` |

Answer: `success`, `verdict` (`ok`, `none`, `refused`), `exit_code` 0, 7 or 10, `error_class`, and `version`, `sha256`, `url`, `published`, `height`, or
`reason`. The reasons, checked in the order of the vectors: see the wallet notice cases of `vectors/commands.json`.
