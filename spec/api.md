<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
> **Everything this API returns about accounts, tokens, datasets and messages was written by
> a stranger.** Escape it before it becomes markup, and check a URL's scheme before following
> it. See [untrusted-data.md](untrusted-data.md) — it also documents the token icon endpoint,
> which is the safe way to display an icon.

# The HTTP API the tools use

Every tool talks to one ZooBC node, or to a gateway that fronts one, over plain HTTP or HTTPS. An https node's
certificate must verify, for the host asked, against the authorities the machine or the language knows; one that does not is no
connection: exit 3, nothing is asked and nothing is signed. No option turns that off.
The base URL is `--api` (default `ZBC_API`, else `http://localhost:8080`); a path after the host
is kept, so `--api https://host/prefix` calls `https://host/prefix/api/v1/...`. Every request
carries `Accept: application/json` and `User-Agent: zbc-cli/1.0`. Written from
the node's `src/api/api_server.cpp` and `json_serializer.cpp`, and from `cpp/cmd/tx_common.h`.

`--timeout` bounds **each wait on the node**: to connect, to send, and for the next part of its
answer. It is not a bound for the whole call, and still less for the whole command: a host that
sends one byte of its answer every few seconds keeps a call open for as long as it sends. What bounds
that is the size: **an answer is read up to 4 MiB** (4 194 304 bytes), body alone, whatever the route
and the status. A longer one is not read to its end and is an error of its own, exit 3
(`node_unreachable`), in plain words: the address, the route, and that the answer is longer than
4 MiB. No node's answer to these routes is that long, so the host is no node. For a submission the
outcome is then *unknown* (section 2a): the host had the transaction. Where a question may go
without an answer (the price, section 3c; the layout, section 3b) a too long answer is no answer.
The C++ tools state the same bound per wait; they have no size limit.

**An answer that ends before the length its header names was not received.** Whatever part of it
arrived is thrown away, also when that part can be read as JSON: it is an error of the connection,
exit 3 (`node_unreachable`), nothing is signed for a chain it names, a price in it is no answer, and
for a submission the outcome is *unknown*. The same holds for a chunked answer without its last
chunk, or that ends inside one (what follows the last chunk, a trailer, is read and not used). An interim answer (a status from 100 to 199)
is none: the answer comes after it. A `Transfer-Encoding` other than `chunked` is no answer that can be read. Ask for the body as it is
(`Accept-Encoding: identity`, or no such header): when a library unpacks a compressed body, its length is not the
`Content-Length`, and nothing can be compared. Look at how you read: a library call that reads "up to N bytes" (which the 4 MiB bound asks
for) often returns what came and reports no error when the connection closed early, so compare what
was read with `Content-Length` yourself. An answer that has no body by its status (204, 304) owes
nothing. The C++ tools stop in the same places and give exit code 8 (`timeout`) for it. Test it against answers that are cut, one of
each form: Node's `fetch` (22) reports a body shorter than its `Content-Length`, and hands over a chunked one without its last chunk as a whole one when the
answer carries `Connection: close`.

**A request is made once.** One that got no answer is not made a second time by the tool or by its library: some repeat a GET by
themselves when the connection breaks (Perl's `HTTP::Tiny`), and whoever limits requests counts each of them.

**JSON is JSON as RFC 8259 has it**: UTF-8, and no `NaN`, `Infinity` or `-Infinity`. A body that
holds one of these words outside a text, bytes that are no UTF-8, or half of a surrogate pair
(`"\ud800"` alone, in whatever member, one that a later member of the same name replaces included) is no JSON, all of it, whatever
else stands in it: such a `node/info` names no chain (exit 3, nothing signed), such a price is no
answer (the default is signed), such a 4xx is in no node's words (exit 3, outcome *unknown*, never a
refusal) and such a 2xx names no transaction (exit 6, outcome *unknown*). Some languages' own
parsers take the three words by default (Python's `json`, for one) or replace bad bytes or half of a pair without a
word: switch that off. The same reading holds for every JSON a tool takes: `--json-input`, a `--request` file, the answer file of
`verify-wallet-notice` and the notice in it. A byte-order mark before the object is not sent by a node; the C++ tools
skip one, Python reads such a body as no JSON, and a port may do either.

**No redirect is followed, whatever the method.** A 301, 302, 303, 307 or 308 is an answer of the
address that was given, and no request of any kind leaves for the address its `Location` names: the
chain to sign for and the price are learned from the address the user gave, and no other host gets
the question that describes the transaction (section 3c). Most HTTP libraries follow a redirect of a
GET by themselves: switch that off for every method, not only for the POST. What the answer then
means:

| The request | A redirect is | Exit code |
|---|---|---|
| `GET /api/v1/node/info` | no chain to sign for: nothing is signed, in the words `cannot read /api/v1/node/info from <api> (HTTP <status>) to learn which chain to sign for; pass --genesis <hex> to sign for a known chain` | 3 |
| the price (`estimate-fee`), the layout (`fee-params`), and every other question that may go without an answer | no answer: the default, as section 3c and 3b say | none of its own |
| any other read | an answer that is not the 200 the command needs: the error of that read | as for any other status |
| a submission | *not sent*, section 2a | 3 |

Cases: "node/info answered with a redirect ...", "fee question answered with a redirect ..." and
"multisig, the inner fee left empty and the question answered with a redirect ..." in
`vectors/commands.json`: the stand-in node answers with a redirect to a second route of its own that
holds a good answer, records every request, and none may reach that route (`not_asked`).

Most commands make at most three calls: `GET /api/v1/node/info` to learn which chain it signs for
(skipped with `--genesis`), `GET /api/v1/blockchain/estimate-fee` to learn what the transaction costs
(skipped when a fee is given, section 3c), then `POST /api/v1/transactions`. The three node-registration
commands make one more, `GET /api/v1/blocks/latest`, for the proof of ownership, and claim-node
another, `GET /api/v1/nodes`, for the node's owner (section 3a); these two are made with
`--offline` too, which otherwise makes none. A command that signs for a node (`node-keys.md` 7) asks
`GET /api/v1/blockchain/fee-params` too, right after `node/info`, when that reply does not settle
what kind of node keys the chain has (section 3b).

## 1. `GET /api/v1/node/info`

Which chain this is and how it verifies signatures.

```json
{"node_id": "<hex node key>", "version": "0.4.1+<commit>", "height": 41153,
 "blockchain_height": 41153, "peer_count": 7, "synced": true, "syncing": false,
 "p2pAddress": "host:port", "archival_node": false, "public_api_url": "",
 "genesis_hash": "CF30B4A8…", "signing_version": 2, "signing_tag": "ZBC-TX",
 "wedge_reason": "", "spine_genesis_hash": "…", "spine_height": 123}
```

The tools read two keys: `signing_version` and `genesis_hash` (hex, **upper case from the node**,
32 bytes; parse case-insensitively). A tool signs for the chain a node names only when the answer is
HTTP 200 with a JSON object in which

- `signing_version` is a JSON integer of 2 or more: not `true`, not the text `"2"`, not absent, not 1, not 2.5, and not `2.0`, `1e1` or `2E0`: a number written with a fraction or an
  exponent is no integer, whatever its value (a language whose JSON reader gives `2.0` and `2` as the same number reads the text of this field). It
  is read at its full width, as a whole number from 0 up that fits 64 bits, and never cut to 32 bits: `-1` and
  `-4294967294` (2 when cut to 32 bits) are no 2, `18446744073709551616` fits no 64 bits and is no whole number of
  a node, and `3`, `4294967297`, `4294967298`, `9223372036854775808` (2^63) and `18446744073709551615` (2^64 - 1) are 2 or more;
- `genesis_hash` is a text of exactly 64 hex characters.

Anything else names no chain, a body that is no JSON included (a proxy's page, an answer cut short). The command stops, exit 3 (`node_unreachable`), nothing is signed, no
price is asked (section 3c) and nothing is posted, with exactly these words, the address as it was
given:

    the API at <api> does not name a chain to sign for (no signing_version 2 and genesis hash in /api/v1/node/info); pass --genesis <hex> to sign for a known chain

A tool never falls back to the legacy digest (`signing.md` 4) because a node did not name a chain: a
signature over it is valid on no chain of today, and an address that answers 200 without
`signing_version` 2 is a proxy, a wrong address or a hostile host, not a node of one. The legacy
digest is signed only when the user asks for it by name, `--genesis v1`. Cases: "no chain to sign
for, ..." and "a chain to sign for, ..." in `vectors/commands.json`.

On a chain with typed node keys `node_id` is the node's key hash and `node_key_type` stands
beside it when the node has a key. That member says the chain has typed node keys; its absence says
nothing (section 3b), and neither does `version`.

## 2. `POST /api/v1/transactions`

Body: one JSON object, `Content-Type: application/json`. This is the `payload` printed by
`--offline`.

| Key | Type | Content |
|-----|------|---------|
| `version` | int | 1 |
| `timestamp` | int | Unix seconds, as signed |
| `transaction_type` | int | the type code |
| `sender_account_address` | hex | the sender's typed account: a ZooBC sender is `00000000` and its 32-byte public key (72 hex). From node 0.6.0 (rule typed_accounts_only) a bare 32-byte key is refused |
| `recipient_account_address` | hex | the recipient's typed account (a ZooBC one: 72 hex, type first), any chain alike; no recipient: `""` |
| `fee` | int | atomic units |
| `transaction_body_bytes` | hex | the body |
| `signature` | hex | the 64-byte signature |
| `message_hex` | hex | present only when there is a message: the exact signed message bytes |
| `escrow` | object | present only for an escrowed transfer: `approver_address` (hex, full 36 typed bytes), `commission`, `timeout`, `instruction` when not empty, and for a funded escrow request `multi_party` (`true`) and `escrow_request_id` (string) |

The node rebuilds the envelope from these fields and hashes it; the hash it returns must equal
the `transaction_hash` the tool computed, otherwise the bytes differ from what was signed.

**Accepted** (HTTP 202, also 200):

```json
{"status": "success", "duplicate": false,
 "message": "Transaction submitted successfully",
 "transaction_hash": "<64 hex, lower case>"}
```

`duplicate: true` means the node already held it. Accepted means admitted to the pool, not
mined (`cli-contract.md` section 6).

**Rejected**: any other status with `{"success": false, "error": "<text>", "code": <status>}`.
The tool classifies the reply into an exit code (`cli-contract.md` section 5), matching the
lower-cased `error` text (the whole body when it is not JSON):

| Condition | Exit |
|-----------|------|
| no HTTP status: connection refused, DNS, TLS | 3 `node_unreachable` |
| no HTTP status: connect timeout, read or write timeout | 8 `timeout` |
| status 500 or above | 9 `node_busy` |
| text contains `fee too low` | 5 `fee_too_low` |
| text contains `insufficient balance`, `insufficient spendable` or `account does not exist` | 4 `insufficient_balance` |
| text contains `not found`, `unknown token`, `unknown or expired token` or `unknown app` | 7 `not_found` |
| any other 4xx in the node's words | 6 `rejected` |

The node's reply is returned verbatim as `api_response`, with `http_code`.

### 2a. What a submission came to

Only a node's own words refuse a transaction. The commands that go on after an answer, or keep a key, depend on the difference (`commands.md` 3 and 4).
The first row that fits:

| Answer | Outcome | Exit |
|---|---|---|
| no connection was made (refused, DNS, TLS, no route) | not sent | 3 |
| the connection broke, or nothing came in time | unknown | 3, or 8 for the time |
| 2xx (any status from 200 to 299, a 201 like a 200) whose `transaction_hash` is this transaction's (any letter case) | accepted | 0 |
| any other 2xx | unknown | 6 |
| 3xx: a POST is never sent on to another address | not sent | 3 |
| 503 with an `error` text that is no gateway code: the node took nothing | not sent | 9 |
| any other 5xx | unknown | 9 |
| 429 | not sent | 9 |
| 4xx with a **gateway code** (an object without `success` and `code` whose `error` is 1 to 64 of `A-Z 0-9 _`, a letter first): not forwarded | not sent | 3 |
| 4xx with any other `error` text | refused | 4 to 7, the table above |
| 4xx without one (an HTML page, an empty body) | unknown | 3 |

A redirect (301, 302, 303, 307, 308) is an answer to report, never a place to go, for a submission as for every other request (see the
start of this page): no request of any method leaves for the address it names. Most HTTP libraries follow a redirect by themselves and make the POST a GET on the way; whatever answers there would then be
read as the outcome. The words: `the API at <api> answered a redirect (HTTP <status> to <Location>) and took nothing; give the address it names as --api`
(`no Location` where the header is missing). Cases: "a submission answered with a redirect ..." in `vectors/commands.json`; the stand-in node
records every request, and none may reach the route the redirect names (`not_asked`). For the two rows of a 2xx: "a submission answered HTTP 201
that names the transaction is accepted" (202 and 299 too) and "... that does not name the transaction: unknown".

After *unknown* only the same signed bytes may be sent again, never a new signature: the first may still be mined. A failed submission's answer has
`transaction_hash` and `transaction_bytes` for that.

## 3. `GET /api/v1/blocks/latest`

Used only to build a proof of ownership (`signing.md` section 6). The tools read `height` and
the hash, named `block_hash` by a node (which answers with the full block) and `hash` by the
archival/gateway build of the API; a port reads `block_hash` and falls back to `hash` when
`block_hash` is not there or an empty text (`null` may be read either way; another kind is no answer).

Both are signed, so they are of their kind or it is no answer: the hash a text of 64 hex, the height
a JSON whole number from 0 to 4294967295. A height above that (never cut), a fraction, `true`, a
text, `null` or no height (never read as 0), or an answer other than HTTP 200 with a JSON object:
exit 1, `Failed to fetch latest block from <url>`, nothing signed, nothing sent.

## 3a. `GET /api/v1/nodes`

Used only by claim-node, whose recipient is the node's owner (and whose message, when someone
else claims, is the notice: `transactions/claim-node.json`). The tools read `nodes`, a list, and in
each entry `node_public_key` (hex, compared with the node key in lower case) and `account_address`
(the owner's typed account in hex, 72 characters for a ZooBC account). A node key that is not in
the list, or is listed with an empty `account_address`, is an error (exit 1), as is a reply other
than HTTP 200 with JSON. A node lists its active registrations by default. On a chain with typed
node keys `node_public_key` is the node's key hash and is compared with that
(`node-keys.md` 6).

```json
{"nodes": [{"node_public_key": "a09aa5f4…", "account_address": "000000005e8eb28d…", "registration_status": 0}]}
```

## 3b. `GET /api/v1/blockchain/fee-params`

Used to learn whether the chain has typed node keys, and for that only by the four registration commands
and the duties (`node-keys.md` 6); and by claim-node, when someone else than the owner claims, for
the wait its notice states: the member `node_claim_delay_blocks`, a whole number above 0, else 40320 (also
when the route cannot be read: the notice never stops a claim). For the node keys the tools look for one member, `node_key_change_delay_blocks`, and at its presence alone: a
number or `null`, it is there only on a chain with typed node keys. HTTP 200 with a JSON object that
lacks it means bare node keys. Anything else leaves the question open, and the command stops (exit 3). Never with `--genesis`.

```json
{"fee_scale": 1000000, "node_key_change_delay_blocks": 721}
```

## 3c. `GET /api/v1/blockchain/estimate-fee`

What a transaction costs at least grows with its size, with the number of registered nodes and with the fee scale the nodes vote, so the
default fee can be too little for any of them. The question is asked, online, for **every transaction for which no fee was given** and
whose default is above 0 (a node's duty pays 0), whatever its size. It is never asked for `voucher-claim` and `allowance-reply`: their fee is
the chain's own figure (`commands.md`). With `--offline` nothing is asked.

**Nothing is asked about a price before the tool knows the chain it may sign for** (section 1): `node/info` first, and when that names no
chain the command ends there, exit code 3, without a request to `estimate-fee`. A host that is no node of the chain gets no question that
describes the transaction. Case: "no chain to sign for and no fee given: the price is not asked".

The query has these parts, in this order, each only where it applies:

| Part | When | Value |
|---|---|---|
| `type`, `body_length`, `message_length` | always | the transaction type; bytes; bytes as sealed |
| `sender` | `attest-event` (type 17), or a node's own account sends | the sender's typed account in hex: who sends decides whether it pays |
| `fires` | `scheduled-transfer` (type 29) | its `remaining_fires` |
| `body` | blocking lines (type 66) | the whole body in hex |
| `actions` | a batch (types 257 and 267) | the number of its lines |
| `escrow=1`, `escrow_instruction_length`, `escrow_lock_seconds`, `escrow_approver_length`, `escrow_kind` | there is an escrow | UTF-8 bytes; the timeout minus the transaction's timestamp, at least 0; typed bytes, 36 for a ZooBC account; `request` when the escrow names an escrow request, else `single` |

```json
{"minimum_fee": 6538815, "escrow_rent": 0, "overpay_refunded": true}
```

`minimum_fee` counts only when it is **a whole number from 0 up that fits 64 bits without a sign**, written as a JSON integer: `-1`, `"5"`,
`1e30`, `5200000.5`, `true`, `null` and 18446744073709551616 are no answer (the last row below), never a low price and never a number cut to
fit. Read it as an unsigned 64-bit number: 18446744073709551615 read as a signed one is -1, a low price; it is a price above the ceiling,
refused by name. Cases: "fee question, the price is ...".

- `minimum_fee` is not above the default: the default is signed.
- It is above the default and at most **500,000,000 atomic units (5 ZBC)**: it is signed, and a line on standard error names it. What is
  paid above the minimum comes back in the same block.
- It is above 500,000,000: nothing is signed and nothing is sent, exit code 2 (`usage`). N is `minimum_fee`, B the bytes of the body, the
  message (a sealed one as sealed) and the escrow part together. The escrow part is the whole escrow block of the envelope (`signing.md` 3):
  57 bytes and the instruction for a ZooBC approver, 12 more when it names an escrow request.
  `the node at <url> names a fee of N atomic units for this transaction of B bytes, above the 5 ZBC this tool pays without being told: ask another node, or give --fee if it is meant; nothing was signed`.
  A batch answers with its summary as always: that transaction's `status` is `not sent`, and what was sent before it stands.
- The reply cannot be read (no answer, another status than 200, no whole number there), or the run is `--offline` and nothing is asked: the default
  is signed. One line on standard error then says that the fee is `assumed` (that word; the rest is the tool's own) where the default may well
  be too little: the bytes B above are more than 256, or a `scheduled-transfer` has more than one fire (the node prices a schedule once per
  fire), or the sender is a node's own account that pays (`queue-attendance`). For any other transaction nothing is said.

A fee that was given is sent as given, whatever its size: nothing is asked and nothing is said.

**The inner fee of a multisig** (`multisig`, the fee of the payment inside it) follows the same rule and has no default of its own. Every
participant signs it, so nobody can raise it afterwards: where the voted fee scale is high, an inner payment signed with too little stays
pending for ever.

- Left empty, online: after the chain is known and before anything else is asked, `GET /api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0`
  (the inner payment: type 1, a body of 8 bytes, no message, no `sender`; the escrow options belong to the outer transaction and are not in
  this question). The **higher of 10,000,000 and the answer** is signed. When the answer is the higher one, a line on standard error names
  it: `the inner fee: N atomic units, the minimum the node names for this transaction (the default, 10000000, is below it)`.
- An answer above 500,000,000: nothing is signed, exit code 2, the sentence above with `give the inner fee if it is meant` and B = 8.
- No answer that counts, or `--offline`: 10,000,000 is signed, and a line on standard error says that it is assumed and where to ask:
  `inner fee: none was given and <why>, so 10000000 atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: ask a node
  GET /api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0 and give it as inner_fee.`, `<why>` being
  `no node is asked (--offline)` or `the node at <api> did not name one`. The check reads the words `inner fee: none was given`.
- A typed inner fee stands, also below the node's price; nothing is asked for it and nothing is said.

The answer names what was signed inside: `inner_fee` and `inner_timestamp` beside `inner_tx_hash`, on success, with `--offline` and when
the send did not succeed. A second signer gives both again, as the inner fee and `--timestamp`, and so signs the same inner transaction
(the same `inner_tx_hash`); with another fee or another second it would be another transaction, whose signatures never meet the first's.

The outer transaction's fee is asked afterwards as for any other transaction. Cases: "multisig, ..." in `vectors/commands.json`.

## 4. Reading back: status and account

The tools do not query these, but every port's HTTP client offers them because a script that
submitted a transaction needs them next.

**`GET /api/v1/transactions/<hash>/status`** (node):

```json
{"transaction_hash": "<hex>", "status": "staging|mempool|confirmed|not_found",
 "description": "…", "block_height": 9530, "mempool_position": 0, "mempool_size": 3}
```

`block_height` only when confirmed; the mempool keys only in the mempool. HTTP 404 with
`status: not_found` when unknown. On a gateway this call reaches the gateway's own node, which
may not hold an old transaction; use the next call there.

**`GET /api/v1/transactions/<hash>`**: the transaction when the node or the archive has it
(HTTP 200), else HTTP 404 `{"success": false, "error": "Transaction not found"}`. A node returns
the envelope fields (`transaction_hash`, `version`, `timestamp`, `transaction_type`,
`sender_account_address`, `recipient_account_address`, `fee`, `signature`, `block_height`,
`transaction_index`, `transaction_body_bytes`, `message_hex`, `escrow`, `transaction_bytes`);
a gateway returns a decoded view with the same identity keys plus `sender`, `recipient`,
`amount`, `detail`. Either way: 200 with a `block_height` means mined.

**`GET /api/v1/accounts/<address>`**: `<address>` is the `ZBC_` form or 64 hex.

```json
{"address": "ZBC_…", "spendable_balance": 0, "balance": 0, "locked_balance": 0,
 "total_balance": 0, "pop_revenue": 0, "transact_policy": 0}
```

is the node's answer (a gateway adds `account`, `account_address` and omits some). An unknown
account is HTTP 404 `{"success": false, "error": "Account not found"}`. Balances are read three
blocks behind the tip.

## 4a. What single commands ask

`commands.md` says what is read from each and in which words a command stops.

| Command | Route |
|---|---|
| `voucher-claim` | `GET /api/v1/vouchers/<claim key hex>?limit=1000[&cursor=]` |
| `allowance-reply` | `GET /api/v1/allowances/<offer id>?message_bytes=` |
| `decline-escrow-request`, `fund-escrow-request` | `GET /api/v1/escrow_requests?address=`, `GET /api/v1/transactions/<id>`, `GET /api/v1/accounts/<hex>` |
| `sender-list-add`, `-remove`, `block-set`, `-remove` | `GET /api/v1/sender-list/entry?holder=&sender=` |
| `sender-list-check`, `-show`, `block-check`, `-show` | `GET /api/v1/accounts/<hex>/sender-list[/check]`, `/block-lines[/check]` |
| `storage-duty` | `GET /api/v1/storage/duty[?node=]` |
| `cancel-pending` | `DELETE /api/v1/transactions/pending/<hash>` |

## 5. Gateway or node

A **node** is what the tools were written against. A **gateway** (`https://…`) is a public
front that forwards writes to a node and serves reads from an archive; it speaks the same paths
with the differences noted above (`hash` for the latest block, richer transaction objects,
`/status` bound to its own node). Signing does not care: `node/info` on a gateway reports the
chain's `genesis_hash` and `signing_version` just the same.
