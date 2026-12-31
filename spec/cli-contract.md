# Command-line contract

What every ZooBC tool promises, in every language. The C++ tools are the reference; a port that
deviates from this document is wrong, not the document. Where this document is silent, the C++
behaviour decides and should be written down here.

## 1. Invocation

```
zbc-cli <command> <params...> [options]         one binary, one subcommand per transaction type
zbc-<tool> <params...> [options]                 the same command as its own binary
printf '%s' '{...}' | zbc-cli <command> --json-input    parameters as JSON on stdin (keeps the key out of `ps`)
zbc-cli <command> --verbose                      prompts for each field, prints human-readable text
zbc-cli list                                     every command with a one-line description
zbc-cli help <command>                           the JSON field names of one command
zbc-cli <command> --help                         options, environment variables, exit codes
```

The first positional parameter is the **signing private key**: 64 hex characters, the 32-byte
Ed25519 seed. When the command's first field is named `sender_privkey` (as `zbc-cli help <command>`
prints it) the key may be omitted, or given as `-`, and `ZBC_KEY` supplies it. For a first field with
another name (`owner_privkey` in `archival-register`, `archival-unregister` and `relay-unregister`,
`node_privkey` in `governance-vote`) `ZBC_KEY` does not apply; its place on the command line is taken as
described under "Every other private key" below.
`verify-message` is the exception: its first parameter is a ZBC address, because verification needs
no key. `decrypt-message` takes the recipient's own key first, under the same `ZBC_KEY` rule.

On a chain with typed node keys a node's key is given as `ed25519:<64 hex>`; 64 hex keeps
its meaning. `node-keys.md` 7 says which commands take it and what else changes with it.

To leave the key out, give exactly one positional parameter fewer than the command requires
(parameters that have a default do not count); the tool puts `ZBC_KEY` in front. It does so only
when the first positional parameter is **not** 64 hex characters. When it is, the tool cannot tell
a typed key from a 64-hex recipient or hash, and a typed key with a later argument missing (an
empty, unquoted `$RECIPIENT` in a script) would shift into the recipient or the body and be
published on chain. So it refuses, with exit code 2 (`usage`) and the message
`ZBC_KEY is set and the first argument looks like a private key: give the key one way`. To pass a
64-hex first parameter (a raw public key as recipient, a 32-byte hash) together with `ZBC_KEY`,
give the key as `-`: the `-` placeholder always means `ZBC_KEY`, whatever follows.

**Every other private key** (a parameter of kind `privkey` that is not `sender_privkey`) can be kept off
the command line too, where every user of the machine reads it in the process list and the shell keeps it in its history:

- `-` reads one line from standard input (without echo at a terminal). Two keys given as `-` are two
  lines, in the order of the parameters. An empty line, or none, is a usage error:
  `<name> is '-' but nothing was read from standard input`.
- `@env` takes it from the variable the parameter's description names in `env` (section 3); when that
  is not set: `<name> is @env but <VARIABLE> is not set`, a usage error.
- With nothing in its place the same variable is used when it is set. So a `ZBC_REGISTERED_KEY` left in the
  environment counts as given.
- `new_node_privkey` of `update-node` is the exception: it is optional and it changes what the command does, so an
  empty place never reads `ZBC_NEW_NODE_KEY`. When that variable is set (and not empty) and the command names no new key, on
  the command line or in the JSON, nothing is asked of a node and nothing is sent, exit code 2 (`usage`):
  `ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, or unset the variable to change the stake only`.
- With `--json-input` the key stands in the JSON, as `@env`, or is left out as above.
- At a terminal nothing of a private key or of a voucher's QR text is shown while it is typed, for `-` and at a
  prompt of `--verbose` alike, and the terminal shows what is typed again when the run is interrupted there (the
  C++ tools leave that to the shell).

A key typed on the command line still works in the ports. The C++ tools refuse it there for the
parameters that have a variable. A voucher's QR text (kind `voucher`) follows the same rules, and every port
refuses it on the command line (`commands.md` 4.2).

Positional parameters and the JSON fields of `--json-input` are the same names, in the same order,
as printed by `zbc-cli help <command>`.

**An empty text in the place of a parameter that has a `default` is the default**, on the command line and in the
JSON; `"0"` is a default like another, and only an empty one is none. The exception is a parameter with
`min_bytes`: left out it is its default, given empty it is refused (a multisig's `nonce`: the nonce 0 is another
account than the one meant). Cases: "... empty places ..." in `vectors/commands.json`.

**Every member of the object of `--json-input` is read or refused, never passed over.** A payment whose `escrow`
was a text went out without its escrow, and one that said `"offline": "true"` was sent. Beside the command's
parameters these members are taken: `fee`, `timeout_seconds`, `timestamp`, `offline`, `hex`, `verbose`,
`api_url`, `message` and `escrow`, an object with `approver`, `commission`, `timeout` and `instruction`.
A command's own parameter of one of these names is that parameter (`message` of `sign-message`).
`liquid-payment` also takes `token_id`, what `--token` says: a command line and a JSON that name two
different ones are refused, `token_id and --token disagree; give it once`, also when the positional `token_id` is
the other one. They are compared as numbers (`7` and `07` are one token, `0` is ZBC and not "nothing"); an empty
`token_id` names none. `--token` is read as that parameter is: a whole number of 64 bits, a minus allowed. The C++ tools take `survival` and
`expiry` too, what their options of that name say; a port, which has neither option, refuses both as
unknown, unless the command has such a parameter. Everything else is a usage error, exit code 2: nothing is
signed and no node is asked.

| Member | Must be | Else |
|---|---|---|
| a parameter of the command | a text, or a whole number from -2^63 to 2^64 - 1 | `<name> must be a whole number or a text (in quotes), got: V` |
| `offline`, `hex`, `verbose` | `true` or `false` | `<name> must be true or false, got: V` |
| `api_url`, `message`, `escrow.approver`, `escrow.instruction` | a text | `<name> must be a text (in quotes), got: V` |
| `escrow` | an object | `escrow must be an object with approver, commission, timeout and instruction, got: V` |
| `fee`, `timeout_seconds`, `timestamp`, `escrow.commission`, `escrow.timeout` | a whole number, section 7 | the words of section 7 |
| another name | | `unknown field in the JSON: <name> (an option such as --encrypt, --chain or --genesis is typed on the command line)`; inside `escrow` `unknown field in the JSON: escrow.<name>` |
| the input itself | an object; UTF-8, every text in it whole Unicode (half of a surrogate pair, `"\ud800"` alone, is no text), as `api.md` 1 has JSON | `Invalid JSON input` |

V is `an object`, `a list`, `a text`, or the JSON of a number, `true`, `false` or `null` (how a fraction or a number
above 64 bits is written there is the tool's own). An `escrow` without an approver, `{}` included, is what
`--escrow-timeout` without `--escrow-approver` is: `Escrow requires --escrow-approver`. A `--offline`, `--hex` or
`--verbose` that was typed stays, whatever the JSON says. Cases: "json, ..." in `vectors/commands.json`.

When more than one thing is wrong, this is the order: every member as the JSON has them, its name and its kind; then the first
missing required parameter (`Missing required field: <name>`), in the order of the command; then `fee`, `timeout_seconds` and
`timestamp`; then the escrow. (The C++ tools may name another of them first.) Of two members of one name the last counts, as in
every common JSON reader. A parameter that is the JSON number `-0` is the text `0`. At a prompt of `--verbose` an empty answer is
the default shown there, also for a parameter with `min_bytes`.

An argument of the command line that is no UTF-8 is refused (exit 2, or 1 where a library finds it), or is carried byte for byte
where the language can; it is never repeated with other characters in it.

A parameter or an option that names a file (a batch's file, `--qr-file`, `--request`, `--test`) names a file of this
machine and is opened as that: never a URL, a stream's name (`php://stdin`) or a command, and no sign in front of
the name (`>`, `|`) means anything.

After the command's parameters come at most two more positional values, the fee and the node's URL. A third
one, a fee given both there and with `--fee`, and a URL given both there and with `--api` are usage errors.

## 2. Options

| Option | Meaning |
|--------|---------|
| `--api <url>` | Node or gateway to talk to. Default `ZBC_API`, else `http://localhost:8080`. `https://` works. How the URL is read: below the table. |
| `--fee <n>` | Fee in atomic units. Default 5 000 000 (0.05 ZBC); 0 when a node's typed key signs (`node-keys.md` 7), except `queue-attendance`. `block-set`, `block-remove`, `voucher-create` pay the default once per line or voucher, a batch any fee once per line (`commands.md`). When no fee was given, the node is asked what the transaction costs at least, whatever its size, and the larger of the two is used; above 500 000 000 (5 ZBC) the command stops, exit code 2, and nothing is signed; without an answer, and with `--offline`, the default is used, and standard error says so where it may well be too little: more than 256 bytes of body, message and escrow part, a `scheduled-transfer` of more than one fire, a node's `queue-attendance` (`api.md` 3c). A fee that was given is sent as given, never raised and never asked about. |
| `--timeout <s>`, `--timeout-seconds <s>` | Bound for each wait on the node: to connect, to send, for the next part of its answer. Not a bound for the whole call or the whole command; an answer is read up to 4 MiB, and a longer one is an error, exit code 3 (`api.md`). A whole number of seconds from 1 to 86400 (a day): 0 is refused (`--timeout must be > 0`), and more than a day in the words `--timeout (seconds) is out of range (at most 86400), got: <value>`, exit code 2; `timeout_seconds` in `--json-input` likewise (`timeout_seconds must be 1 .. 86400`). Default, for every command: `ZBC_TIMEOUT` when it is digits only and from 1 to 86400, else 20. Any other value of the variable (`abc`, `12abc`, `0`, `86401`, ` 5`, `+5`, empty) is not used, without a word and without an error. A typed `--timeout` wins over the variable, also a typed 20. Cases: "--timeout ..." and "ZBC_TIMEOUT=..." in `vectors/cli.json`; "the time-out, ..." in `vectors/commands.json`, where the stand-in node takes a question and never answers it and the run must end within `seconds_at_most`, and with `ZBC_TIMEOUT=+1` not before `seconds_at_least` (the default's 20 seconds are waited; the cases of `cli.json` ask no node and hold only that such a value is no error). A command makes at most three calls (the chain, the price when no fee is given, the transaction); one more when it must learn what kind of node keys the chain has, the node-registration commands one more and claim-node two more (`api.md`). |
| `--genesis <hex>` | Sign for the chain with this genesis block hash without asking the node. Offline signing, or an unreachable node. `--genesis v1` forces the legacy unbound digest, and nothing else does. Default: ask `--api`; an answer that names no chain (`api.md` 1) is exit 3, never the legacy digest. |
| `--json-input` | Read the parameters as one JSON object from stdin. |
| `--verbose`, `-v` | Interactive prompts and text output instead of JSON. |
| `--message <text>` | Optional transaction message (plain messages are capped at 256 bytes). |
| `--encrypt` | Seal `--message` to the recipient (`signing.md` 8; ZBC recipients only). The payload carries the sealed bytes in `message_hex`; the output still prints the plaintext as `message`. |
| `--chain <name>` | Read the recipient as an address of this chain: `zbc`, `btc`, `eth`, `sol`, `dot`, `ada`, `xrp`, `trx`, `xtz` (their other names: `addresses.md` 3). Detection is automatic; this forces a reading, and three texts are read only with it: 64 hex (`--chain zbc`), a Solana key in one letter case (`--chain sol`), 40 hex without `0x` (`--chain eth`). `addresses.md` 3. |
| `--rule <name>=on`, `--rule <name>=off` | State that a chain rule is in force, or is not, for the block the transaction goes into (section 9). May be given several times. |
| `--private`, `--allow <a,b,...>`, `--holder <account>`, `--request <file>`, `--qr-file <path>`, `--create-tx-id <n>`, `--test <file>`, `--node <node>` | Options of single commands. The description of a command lists the ones it takes in `options` and says what they do in `notes`; on any other command they are a usage error. |
| `--escrow-approver <addr>`, `--escrow-commission <n>`, `--escrow-timeout <unix s>`, `--escrow-instruction <s>` | Turn a transfer into an escrow. The timeout is an absolute future Unix time in seconds. |
| `--hex` | `sign-message` and `verify-message` only: the message is given as hex bytes, not text. |
| `--offline` | Build, sign and hash, print every intermediate byte string (section 4) and exit 0 without submitting. Nothing is asked of a node, so `--genesis` (or `ZOOBC_GENESIS_HASH`) is required; the node-registration commands still read the latest block for their proof of ownership, and claim-node the node registry. |
| `--timestamp <unix seconds>` | The transaction timestamp, instead of the clock. With `--offline` the output is reproducible byte for byte; that is how `spec/vectors` are made. Also fixes a multisig inner transaction's timestamp. |

Options may appear anywhere on the command line. An unknown option, and one the command does not take, is a usage
error; the ports say `<option> does not apply to <command>` and `<command> carries no message` (`--message`),
the C++ tools `Unknown option: <option>`.

## 3. Environment

| Variable | Used for |
|----------|----------|
| `ZBC_KEY` | The sender private key when the key parameter is omitted (section 1) or `-` (also inside stdin JSON). |
| `ZBC_NODE_KEY` | A node's private key: `node_privkey`, wherever it stands. |
| `ZBC_NEW_NODE_KEY` | `new_node_privkey` of `update-node`, only when the command says `@env`; set and not named, the command is refused (section 1). |
| `ZBC_REGISTERED_KEY` | The key being registered: `gateway_privkey` of `register-gateway` and `gateway-heartbeat`, `relay_privkey` of `register-relay`, `registered_privkey` of `registration-proof`. |
| `ZBC_VOUCHER` | The QR text of `voucher-claim`, which holds a private key. |
| `ZBC_API` | Default for `--api`. |
| `ZBC_TIMEOUT` | Default for `--timeout`, when it is a number of seconds that option takes. |
| `ZOOBC_GENESIS_HASH` | Default for `--genesis`. It does not stop the question what kind of node keys the chain has (`node-keys.md` 7). |

Command-line options always win over environment variables. A variable that is set and is no UTF-8 is never taken for one that is
not set: a key or a genesis hash is refused as malformed, and with such a `ZBC_API` nothing is asked, signed or sent (exit 2 or 3).

**The node's URL** (`--api`, the positional URL, `api_url` in `--json-input`, `ZBC_API`) is read by one
rule, before anything is asked, and a URL the rule refuses is a usage error, exit code 2, in the words
`--api: the node URL <url> <why>`:

- the scheme is `http://` or `https://`, in any letter case; a text without `://` has none and is
  asked over http (`node.example.org:8080`). Any other scheme: `is neither http:// nor https://`. Do
  not hand the text to your language's URL library unchecked: Python's opens a file for `file://` and
  speaks FTP for `ftp://`;
- then the host, up to the first `/`: not empty (`names no host`), without `@`, `?`, `#`, a backslash,
  a space or a control character (`is refused: its host part holds ...`); an IPv6 address stands in
  brackets (`opens an IPv6 address with '[' and does not close it`), a port or nothing follows them (`has something
  after its IPv6 address that is not a port`), and between them stand only hex digits, `:` and `.` (`has a malformed
  IPv6 address`); without brackets a host has one `:` at most (`has more than one ':' (an IPv6 address goes in
  brackets)`). The host is asked in lower case; one with letters outside ASCII is converted as names are, or
  not found: exit code 3;
- a host that is nothing but hex characters, 48 or more of them, with or without `0x` before them (N
  below counts the `0x`), names no machine: it is a private key typed in the place of the address, and looking it up would carry it to a
  name server. It is refused before anything is looked up or asked, with or without a scheme, a port or a
  path around it, in words that do not hold it:
  `--api: the node URL is refused: it is nothing but <N> hex characters, which names no machine. They are
  not repeated: they may be a key given in the wrong place. Nothing was asked of it`. 47 are a host like
  another. The test has its place in the order of the rule: after the scheme's, after those of the
  characters of the host part and of the path, and after the brackets' (a URL one of those refuses is
  refused in their words, and what may be a key in it is not repeated, section 4); before the port's
  (`<64 hex>:99999` is refused as hex). It covers no more than its words say: a host with one character
  that is no hex (a key with a typing error, the second limit of section 4; a key with a dot at its end)
  is a host like another, and when a node is asked it is looked up, so such a text does reach the
  resolver;
- a port, when one is given, is 1 to 5 digits and from 1 to 65535 (`has a port that is not a number
  from 1 to 65535`); without one it is 80, or 443 for https;
- the rest is a path, kept in front of every route, without the `/` at its end; `?`, `#`, a backslash,
  a space or a control character in it: `is refused: its path holds ...`.

With `--offline` nothing is asked, and the hex test is the only one applied, to a URL that passes the
tests before it: that URL is refused with `--offline` too, wherever it came from (`ZBC_API` included; an
`--api` that is typed wins over the variable, which is then not looked at). A URL one of the tests before
it would refuse is not looked at with `--offline`, a key in it or not: `ftp://<64 hex>`, `<64 hex>/a b`
and `u@<64 hex>` are exit code 2 when a node is asked, and exit code 0 with `--offline` (nothing is looked
up, the transaction is signed and no output holds the text). A text that passes the rule
and is no address of a node is a host nobody answers at: exit code 3, and never an internal error (exit
code 1). Cases: "--api ...", "a key typed after --api ...", "a key typed as the positional URL",
"48 hex characters after --api ...", "47 ...", "ZBC_API holds a key ..." and "ZBC_API with another scheme ..." in `vectors/cli.json`;
"ZBC_API holds a key: refused, and no request is made" in `vectors/commands.json`.

## 4. Output

Exactly one JSON object on stdout, nothing else on stdout. Diagnostics go to stderr. Whitespace
and key order are not part of the contract: `zbc-cli` pretty-prints, some single-purpose binaries
print one line. Parse it as JSON.

Every object carries `"success": true|false`.

No output carries a private key: not on stdout, not on stderr, not with `--offline`, not in an
error. A parameter of kind `privkey` or `voucher` (`spec/transactions/index.json`: the signing key, the
co-signer keys of a multisig, a node, gateway or seat key) is never echoed.

**A typed value that may be a key is never repeated.** Typed is what the caller gave for this run: every
argument of the command line, the command's name included, the text read with `--json-input` (as it is written
and as it reads: `\u0063` in the middle of a key is the character c, so every name and every text of the object
that was read counts too), each line of
a batch file (`commands.md` 3), and the values of the environment the tool reads (`ZBC_API`, `ZBC_TIMEOUT`,
`ZOOBC_GENESIS_HASH`; not the variables that are the place for a secret, as `ZBC_KEY`: nothing prints
those). A typed value may be a key in two ways, and no error (the `error` and `hint` of the JSON, the `Error:` line of `--verbose`), no
`Unknown command` line and no progress line on standard error repeats it: it may be a private key given
one place too far (as the amount, the fee, a timestamp), and whoever runs the tool as a child process logs
what it says.

- **48 or more hex characters in a row**, wherever they stand in what was typed: that run of characters is
  not repeated (a key pasted some characters short is still a key; an Ethereum address, 40, stays readable,
  and so do 47). The comparison ignores letter case and holds in both directions: a run in the text is not
  repeated when it is part of a typed run or a typed run is part of it, so a key cut short or lengthened by
  a neighbour is covered.
- **A whole value of 60 to 130 characters (bytes of its UTF-8) that is hex but for one or two of them**: a
  key with a typing error (`O` for `0`), or one error and its `0x`. The whole value is not repeated,
  whatever its letter case. Whole is the argument as typed, the argument without the dashes before it, and
  each part of a typed text between the marks an option or a JSON text puts around a value
  (`"` `'` `=` `:` `,` `;` `/` `@` `?` `&` `(` `)` `[` `]` `{` `}` `<` `>` `|`), taken once with a space, a
  tab and a line end as marks too and once without. A value of 59 characters, or one with three characters
  that are no hex, is shown.

A tool may leave the value out of its sentence or put a name in its place; the C++ tools write
`<N hex characters, not repeated: they may be a key>`, N the length of the run, and
`<N characters, not repeated: they may be a key>` for a whole value. What the tool itself names
stays as it is: the answer's fields that are no sentence (`transaction_hash`, `transaction_bytes`, `digest`,
`signature`, `chain_genesis` and `genesis_hash`, which repeat a `--genesis` that was typed), and a hash in a
sentence that nobody typed. Do it in the one place every error leaves through, not in each sentence. Cases:
"a key typed ...", "a key with ...", "48 hex characters ...", "47 ...", "60 characters ...", "59 ...", "130 ...", "131 ..." and
"ZBC_API with another scheme ..." in `vectors/cli.json` (`output_excludes`: the texts that stand nowhere on
stdout or stderr).

**Which words count.** The words of a refusal are part of this contract where a page of this folder quotes them or
a case of `vectors/` records them. A tool's own are: the text of `--verbose` and of a prompt, the layout of
`list` and `help`, the reason after the last colon of a failed connection (`Connection failed: <route> on <api>:
<reason>`), a line on standard error (one about an assumed fee holds the word `assumed`), the sentence for a value
outside `min`, `max`, `min_bytes`, `max_bytes` or `not_zero`, and whether a field that repeats an address (`recipient`)
gives it as typed or in its canonical form.

**A submitted transaction, accepted by the node:**

| Key | Meaning |
|-----|---------|
| `transaction_hash` | Hex. The transaction's identity on the chain. |
| `transaction_type` | Numeric type code. |
| `sender_account_address`, `recipient_account_address` | The typed accounts as sent (a ZooBC account: 72 hex, `00000000` and the key). |
| `fee`, `timestamp` | As signed. |
| `api_response` | The node's reply, verbatim. |

Some commands add fields of their own; `approve-escrow`, for example, adds
`escrowed_transaction_hash`, the hash of the escrow being decided, while `transaction_hash` stays
the approval's own hash.

**An error, from the tool or from the node:**

| Key | Meaning |
|-----|---------|
| `error` | One sentence for a human. |
| `exit_code` | The process exit code, see section 5. |
| `error_class` | The name of that code. |
| `http_code` | Present when the node answered with an error status. |
| `api_response` | The node's reply, verbatim, when there was one. |
| `outcome` | For a submission that did not end well: `refused`, `not_sent` or `unknown` (`api.md` 2a; the C++ tools say `not_accepted` for a redirect). After `unknown` the command is never run again: the first transaction may still be mined. |

**`--offline`**, instead of submitting, exits 0 with:

| Key | Meaning |
|-----|---------|
| `offline` | `true`. |
| `transaction_hash`, `transaction_type`, `sender_account_address`, `recipient_account_address`, `fee`, `timestamp` | As above. |
| `signing_version` | 2, with `genesis_hash` (hex); 1 only after `--genesis v1`. |
| `unsigned_bytes` | Hex. The serialised transaction without its signature, the bytes the digest is computed over. |
| `digest` | Hex. The 32 bytes actually signed (`signing.md`). |
| `signature` | Hex. 64 bytes for a ZBC sender. |
| `transaction_bytes` | Hex. `unsigned_bytes ‖ signature`; `transaction_hash` is its SHA3-256. |
| `payload` | The JSON object that `POST /api/v1/transactions` would have received (`api.md`). |

plus `message`, `escrow` and the command's own fields when present. Nothing else prints.

**`sign-message`** returns `address`, `public_key`, `message`, `message_hex`, `digest`, `scheme`
(`ZBC-MSG-v2`), `genesis_hash` and `signature` (hex). **`verify-message`** returns `valid`, `address`, `digest`,
`scheme`, `exit_code` and `error_class`. **`decrypt-message`** `<recipient_privkey> <message_hex>`
opens a field sealed with `--encrypt` and returns `recipient` (the `ZBC_` address of the key),
`message` (the plaintext as text) and `message_hex` (its bytes). The other commands that send no transaction
are in `helpers.json` and `commands.md` 12. The batches answer for all their transactions at once (`commands.md` 3).

## 5. Exit codes

| Code | `error_class` | When |
|------|---------------|------|
| 0 | `ok` | Done. For a transaction: the node accepted it into its pool. |
| 1 | `internal` | Anything not classified below: signing, hashing, a bug; an answer of the node that holds something else than the command reads there (`commands.md`), a node key that is not in the registry (`api.md` 3a). |
| 2 | `usage` | Bad or missing arguments, a malformed address, an unknown option. |
| 3 | `node_unreachable` | Connection refused, DNS, TLS, no route; a redirect, or a gateway that did not forward (`api.md` 2a). Also a command for a node when the node does not say what kind of node keys its chain has (`node-keys.md` 6). |
| 4 | `insufficient_balance` | The node says the sender cannot pay (fee, or unknown account). |
| 5 | `fee_too_low` | The node says the declared fee is below its enforced minimum. |
| 6 | `rejected` | Any other validation rejection by the node (HTTP 4xx in its words, `api.md` 2a). Also an answer that names no transaction, and a check whose answer is no (`commands.md` 12.3). |
| 7 | `not_found` | Unknown transaction, escrow or token. |
| 8 | `timeout` | The node did not answer within `--timeout`. |
| 9 | `node_busy` | The node answered 5xx or 429: emergency mode, backpressure. |
| 10 | `verify_failed` | `verify-message`: the signature does not verify; `verify-wallet-notice` likewise. `decrypt-message`: the key does not open the message, or the sealed bytes were altered or cut short. |

A script can branch on the exit code alone; the JSON carries the same information for logging.

## 6. What "accepted" means

Exit code 0 on a transaction means the node **accepted it into its pool**, not that it is in a
block. Nodes admit a transaction before checking balances and state in depth. A transaction can
be accepted and then never be mined, for example when the balance is insufficient at execution
time. Confirmation is a separate query, described in `api.md`. A pending transaction that is not
mined within about an hour is dropped.

State reads (balances, holdings, datasets) are served three blocks behind the tip. A transaction
mined at height H is visible in reads from height H+3 onwards.

## 7. Amounts

All amounts are integers in atomic units. 1 ZBC = 100 000 000 atomic units. Token amounts use the
same 10^8 scale regardless of the decimals the token declares; the declared decimals only affect
how wallets display the token.

**No number is negative**: not the fee (`--fee`, the positional fee, `fee` in `--json-input`), not an
amount, a count, a height or a time, not an escrow's commission or timeout, as an argument and inside
`--json-input` alike, written as a JSON number or as a text. A leading minus is a usage error, exit
code 2, before anything is signed, with the words `<name> must not be negative, got: <value>`, where
`<name>` is the parameter as its description names it (`amount`), the option (`--fee`,
`--escrow-commission`) or the JSON field (`fee`, `timestamp`, `escrow.commission`). For the positional
fee the words are `Fee must be a whole number of atomic units, got "<value>"`. A tool that takes the
minus writes the number as 2^64 minus it: a fee of `-1` would be signed as 18 446 744 073 709 551 615.
It is the minus that is refused, not a value below 0: `-0` is no amount either (test the text, not
the number read from it), and `-0` is an id, the id 0.
The one exception is an **id** (a token, an app, a market, an order, an offer, a schedule, a trigger, a
transaction): it is the first 8 bytes of a hash read as a signed integer, so `-5` is an id like any
other. In `transactions/` every whole-number parameter but an id has `"min": 0` or a higher minimum;
an id is the `int64` without `min`. Cases: "a negative ..." in `vectors/cli.json`.

**A whole number of a node's answer that a tool prints** (`left`, `amount`, `claim_yield`) is printed with all its digits, never as
a number with a point or an exponent.

**A number is written with digits only** (an id may have a minus in front). In `--json-input` it is a
JSON integer or a text of digits: `"timeout": 1800000000` and `"timeout": "1800000000"` are the same.
A fraction, an exponent, a word, `true`, `null` or a list where a whole number belongs is a usage
error, exit code 2, that names the field (`escrow.timeout must be a whole number ...`,
`fee must be a whole number ...`), also inside `escrow`; it is never an internal error (exit 1) and
never a number cut short (1.5 read as 1). An escrow's `approver` and `instruction` are texts: a number
there is a usage error too. A port refuses a plus sign before a number and a space before or after it
(`+5`, `" 5"`), as an argument and in `--json-input`. The C++ tools take those two forms; the ports
are the stricter side on purpose, and no vector holds them. Cases: "json-input, the escrow's ..." in
`vectors/cli.json`.

**The digits are the ten characters `0` to `9`**, and a line end is a space like any other: no number
ends with one or begins with one. The digits of another script (`١٢`, `１２`) and `"7\n"` are a usage
error, exit code 2, in every place a number stands; every tool refuses them, the C++ tools too. Test a
number with the character class `[0-9]` over the WHOLE text. In most languages the pattern `\d` also
takes the digits of every other script, `$` also stands before a last line end, and the function that
then reads the number takes both, so `^\d+$` signs an amount of 12 for `١٢` and of 7 for `"7\n"`.
The same holds for hex: 63 hex characters and a line end are not a key. Cases: "a number in ..." and
"a number with a line end ..." in `vectors/cli.json`.

## 8. Keys, addresses, signing

- Keys are Ed25519. A private key is the 32-byte seed, written as 64 hex characters.
- An account address is the public key encoded with the prefix `ZBC_` followed by seven groups of
  eight characters. A node address uses the prefix `ZNK_`. The exact encoding is in `addresses.md`.
- A node address is not an account: as recipient, escrow approver or any other account it is a usage
  error (exit 2), before any request (`addresses.md` 3).
- **Transaction signature** (signing version 2, all live chains): Ed25519 over
  `SHA3-256("ZBC-TX" ‖ genesis_block_hash ‖ unsigned_transaction_bytes)`. A signature is valid on
  one chain only. The tools ask the node which chain they are talking to; `--genesis` states it
  without asking. Signing version 1, `SHA3-256(unsigned_transaction_bytes)`, exists only for
  chains that predate version 2 and is selected with `--genesis v1`.
- **Message signature** (`ZBC-MSG-v2`): Ed25519 over `SHA3-256("ZBC-MSG-v2" ‖ genesis_block_hash ‖
  message_bytes)`, valid for one chain. The chain comes from `--genesis <hex>` or a node; `v1` is a
  usage error in `sign-message`. Verification takes the signer's ZBC address, which is the public key.
  `ZBC-MSG-v1` signatures were accepted until 2026-12-01 and are refused since (`signing.md` 5a).
  A message signature can never be replayed as a transaction, because the two digests are
  prefixed differently.

## 9. Chain rules

A chain changes a rule at a block height, not with a release, and some rules change the bytes a
tool signs: the multisig participant's digest (`multisig_participant_tag`), the root and the size
bound of a stored file (`stored_file_owner_root`, `stored_file_size_bound`), the registered key's
proof of a gateway and a relay (`registry_key_proof_of_possession`). The description of a command
names the rules its bytes depend on in `rules`.

The C++ tools build both forms. Online they ask the node (`GET /api/v1/blockchain/rules`, member
`active_next_block` of the rule); offline the form must be stated, `--rule <name>=on` or
`--rule <name>=off`, and a command whose bytes depend on a rule that was not stated is a usage
error there.

**A port builds one form: the rule in force**, which is the form of every chain started with node
release 0.7.2. So in a port:

- `--rule <name>=on` is accepted and changes nothing, for any name. The same command line then runs
  in the C++ tools and in a port, which is how the vectors are made and checked.
- `--rule <name>=off` for a rule the command's description names is a usage error: the port does
  not build the form before the rule. For a rule the command does not depend on it changes nothing. The words:
  `this tool builds the form of rule <name> in force (the chains of 0.7.2): --rule <name>=off asks for the form before it, which it does not build; nothing was signed`.
- `--rule` without `<name>=on` or `<name>=off` is a usage error (`--rule takes <name>=on or <name>=off`), and so is a
  rule stated twice (`--rule <name> is given twice`).
- A port never decides a form by a node's version, and never asks the rules route to choose
  between two forms: it has one.

## 10. Where the C++ tools and a port differ

Both make the same transaction from the same input. What one of them takes and the other refuses, on purpose:

| | The C++ tools | A port |
|---|---|---|
| `+5`, `" 5"`, `"5 "` | read as 5 | refused (section 7) |
| a node's, gateway's or relay's key typed on the command line | refused | taken (section 1) |
| `--offline` with a rule that was not stated | refused, `--rule <name>=on` or `off` is asked for | the form in force (section 9) |
| `register-node`, `update-node`, `claim-node` with `--offline` | the block of the proof is stated, `--block-height` and `--block-hash` | the block is read from the node (section 2) |
| `archival-register`, `archival-unregister`, `fund-longevity`, `governance-vote`, `relay-unregister` | programs of their own (`binary` in `transactions/`), not in `zbc-cli` | commands like the others |
| the key of `fee-vote-commit` and `fee-vote-reveal` | `node_privkey`: `ZBC_NODE_KEY` or `ZBC_KEY`; two different keys are refused | `sender_privkey`, `ZBC_KEY` |
| the key of `governance-vote` | `node_privkey`: `ZBC_NODE_KEY` or `ZBC_KEY`; two different keys are refused | `node_privkey`, `ZBC_NODE_KEY` (section 1) |
| `update-node` that raises the stake of a node named only by its `ZNK_` name | taken: the owner's key signs, there is no proof (rule `node_raise_by_owner`) | refused: a proof line or the node's key is needed |
| a typed account in hex, or 64 hex, as `release_address` (`register-release`), `new_authority` (`release-authority-propose`), `opponent` (`app-create`) | read | refused: an address is needed |
| no `--genesis`, and the node serves a chain the tool does not know (not built in, not in `ZBC_KNOWN_CHAINS`) | nothing is signed, exit 2, the chain's genesis hash is in the words | signed for the chain the node names |
| `--network <name>` | a known chain by its name; nothing is signed (exit 2) when the node answers and serves another chain | not there: refused as unknown |
| the transaction's own survival deposit and expiry window: `survival` and `expiry` in the JSON, `--survival`, `--expiry` | taken | not there: refused as unknown |
