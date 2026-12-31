<!-- SPDX-License-Identifier: MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci -->
# Addresses

How a ZooBC account or node is written, and what bytes it stands for. Written from the C++
reference (`cpp/libzbc/src/crypto/slip10.cpp` for the text form, `address_decode.cpp` and
`cpp/cmd/tx_common.h` for detection) and checked against `vectors/addresses.json`.

## 1. Account address bytes

On the chain an account is a **typed byte string**: a 4-byte little-endian `int32` account type,
then the key or address payload of that type.

| Type | Name | Payload | Text form |
|------|------|---------|-----------|
| 0 | ZooBC | 32-byte Ed25519 public key | `ZBC_…` (section 2); 64 hex only with `--chain zbc` (section 3) |
| 1 | Bitcoin (legacy) | 20 bytes | `1…`, `3…` (also types 5–9 below) |
| 2 | empty | none | used in the envelope for "no recipient" and "no escrow" |
| 3 | Estonia eID | 32 bytes | not produced by the tools |
| 4 | Ethereum | 20-byte address | `0x` + 40 hex |
| 5 | Bitcoin P2PKH | 20-byte hash160 | base58check, version `0x00` |
| 6 | Bitcoin P2SH | 20-byte hash160 | base58check, version `0x05` |
| 7 | Bitcoin P2WPKH | 20-byte witness program | bech32 `bc1q…` (v0, 20 bytes) |
| 8 | Bitcoin P2WSH | 32-byte witness program | bech32 `bc1q…` (v0, 32 bytes) |
| 9 | Bitcoin Taproot | 32-byte witness program | bech32m `bc1p…` (v1, 32 bytes) |
| 10 | DataSet object | 32-byte object id | `ZBS_…` (section 2, prefix `ZBS`) |
| 11 | Solana | 32-byte Ed25519 key | base58, 32 bytes |
| 12 | Polkadot | 32-byte AccountId | SS58 |
| 13 | Cardano | 28-byte payment key hash | bech32 `addr1…`: an enterprise address (header `0x61`), or a base address, whose payment key it is (section 3) |
| 14 | Ripple | 20-byte hash160 | base58check in the Ripple alphabet, version `0x00`, `r…` |
| 15 | Tron | 20-byte Keccak address | base58check, version `0x41`, `T…` |
| 16 | Tezos | 20-byte blake2b-160 key hash | base58check `tz1…`, prefix `06 a1 9f` |
| 17 | Node | 32-byte key hash | `ZNK_…`; chains with typed node keys only (`node-keys.md`) |
| 18 | Quantum | 32-byte hash of two public keys | `ZBQ_…` (section 2a); chains with rule `quantum_accounts` only, from node 0.7.3 |

A ZooBC account is therefore 36 bytes: `00 00 00 00` followed by the public key. That is what the
envelope carries for sender, recipient and escrow approver, and what appears in the API as
`sender_account_address` / `recipient_account_address` when 72 hex characters long. The submit
payload sends them the same way, typed (72 hex for a ZooBC account): from node 0.6.0 (rule
typed_accounts_only) a bare 32-byte key is refused as an account (`api.md`).

## 2. The `ZBC_` text form

An account (`ZBC`), a node (`ZNK`) and a dataset object (`ZBS`) are written the same way, with a
different three-letter prefix:

1. Take the 32-byte payload (the public key for `ZBC` and `ZNK`, the object id for `ZBS`; on a chain
   with typed node keys, `ZNK` takes the node's key hash: `node-keys.md`).
2. Append the 3 ASCII bytes of the prefix: 35 bytes.
3. `checksum = SHA3-256(those 35 bytes)[0..3]`.
4. Replace the 3 prefix bytes with the 3 checksum bytes: still 35 bytes.
5. Base32-encode (RFC 4648 alphabet `A–Z2–7`, no padding): 35 bytes is exactly 56 characters.
6. Write `PREFIX_` then the 56 characters in seven groups of eight separated by `_`.

    ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I

is 66 characters. Node addresses look the same with `ZNK_`; the checksum differs because the prefix
bytes are hashed, so a key's `ZBC_` and `ZNK_` forms never share their last characters.

**Decoding** looks only at the 59 significant characters — the 3-letter prefix and the 56 of
base32. Everything else in the written form is cosmetic: the separators `_` and `-`
(interchangeably, and mixed), whitespace (a line-wrapped paste, a chat client), and any letter
case; a form with no separators at all is the same address. Whitespace is the six of ASCII (space, tab, line feed, vertical tab, form feed,
carriage return); a tool may drop other spaces of Unicode too: the checksum tells. Strip `_`, `-` and whitespace,
uppercase, then: the prefix is the first three characters, the body must be exactly 56 characters
and decode to 35 bytes, and the checksum must match when recomputed with that prefix. This is the
rule the wallet applies before it decodes, and the node and the C++ tools apply the same one (node
commit 12a716b9). `ZBC_` and `ZNK_` bytes are the same key; which prefix a tool expects is a matter
of role, not of format.

Auto-detection of a recipient's chain (`DecodeAddress` without a chain hint) takes the bare form
as ZooBC only behind a `ZBC`/`ZBS` prefix with a base32 body: without a separator nothing else
marks the string as ZooBC, and no other supported chain writes an address as 59 base32 characters.

The canonical form is upper case with `_`. Tools print that form.

## 2a. The `ZBQ_` text form

A quantum account (type 18) signs every transaction with Ed25519 and with ML-DSA-44 (FIPS 204) together. Its address is a hash of
both public keys:

    account = 12 00 00 00 ‖ SHA3-256("ZBC-ACCOUNT-PQ-V1" ‖ Ed25519 key (32) ‖ ML-DSA-44 key (1312))        36 bytes

It is written like a `ZBC_` address, with one difference in step 2 and 3 of section 2: **the four type bytes come before the
payload in what the checksum covers**.

    checksum = SHA3-256(12 00 00 00 ‖ payload (32) ‖ "ZBQ")[0..3]

    ZBQ_BXR7VTNC_3CCADZPJ_MZP6XD3X_SE7NUBC5_F3KCJKA2_NC7UTRN4_JULXJYHK

is the account `12000000 0de3facda2d88401e5e9665feb8f77913eda045d2ed424a81a68bf49c5bc4d17`. The difference is on purpose: a program that
does not know the prefix finds the checksum wrong and sends nothing, where the common checksum would have it pay the `ZBC_`
account of those 32 bytes, which nobody holds a key of. Never write the 32 bytes behind another prefix.

These tools read such an address wherever an account is named and pay it. They do not make such an account and do not sign for it: the
C++ tools of the node release 0.7.3 do (`zbc-send --quantum`). On a chain without the rule the node refuses the transaction
("Invalid account address type").

## 3. What the tools accept as a recipient

One reader reads every address: `DecodeAccountAddress` (`cpp/libzbc/src/crypto/address_decode.cpp`),
which `parse_address` of the tools calls. A text it refuses is refused: nothing reads it a second
time. (The tools before node release 0.7.2 had a second, laxer reading for what the first one
refused. It is gone, and with it the labels `ETH (compact)`, `BTC P2PKH`, `ZBC` and `DATASET`.)

`--chain <name>` names the chain: `zbc` (`zoobc`), `zbs` (`dataset`), `btc` (`bitcoin`), `eth` (`ethereum`, `evm`),
`sol` (`solana`), `dot` (`polkadot`, `substrate`), `ada` (`cardano`), `xrp` (`ripple`), `trx` (`tron`), `xtz`
(`tezos`), in any letter case. A name that is none of these is no hint at all: the text is read as
if no chain were named. Only the envelope's `recipient` is read with `--chain`; every address inside
a body, the escrow approver and every list of accounts are read without it.

The steps, in this order. The first that applies decides.

1. Strip spaces, tabs, carriage returns and line feeds from both ends. An empty text is refused.
2. **ZooBC prefixes.** Only when no chain is named, or the chain named is `zbc` or `zbs`, and the
   text has the ZooBC shape (below). Take the first three significant characters (section 2):
   `ZTX` is refused ("a transaction id, not an account"), `ZBG` is refused ("a gateway's machine
   key, not an account"), `ZBR` is refused ("a relay's machine key, not an account"), and any prefix
   other than `ZBC`, `ZBQ`, `ZBS`, `ZNK` is refused ("names no account"). `ZNK` is read by step 5 as the
   ZooBC text form and its 32 bytes become the node's own account, **type 17** (`Node`).
3. **64 hex characters** (any case). With `--chain zbc`: the account of that key, type 0. With no
   chain named: refused, "64 hex characters are a key or a hash, not an address". With any other
   chain: step 5 decides (and refuses).
4. **`0x` or `0X` and 40 hex characters, in mixed case**, when no chain is named or the chain is
   `eth`: the 40 digits carry an EIP-55 checksum and it must match, else the text is refused.
   Digits whose letters are all in one case carry no checksum and pass. The checksum: take
   Keccak-256 (the hash Ethereum uses, padding byte `0x01`; this is not SHA3-256) of the 40 digits
   in lower case as ASCII; digit `i` is a capital letter exactly when hex digit `i` of the hash is 8
   or more. 40 hex without `0x` is never checked.
5. **The reading the chain asks for.**
   - `eth`: an optional `0x`/`0X`, then exactly 40 hex. Type 4.
   - `sol`: base58 that decodes to exactly 32 bytes. Type 11. (No rule about letter case here.)
   - `dot`: a valid SS58 text with a 32-byte account id. Type 12.
   - `zbc`, `zbs`: the ZooBC text form of section 2 only. Prefix `ZBS` gives type 10, `ZBQ` type 18, `ZBC` type 0.
   - `btc`, `ada`, `xrp`, `trx`, `xtz`: the hint is a check, not a reading. The text is read by
     detection (step 6), and a result of another chain is refused. Types 1, 5, 6, 7, 8, 9 are
     Bitcoin, 13 Cardano, 14 Ripple, 15 Tron, 16 Tezos.
   - no chain: detection.
6. **Detection.** The forms are tried in the order below. A text that *begins like* a form with a
   checksum and then fails it is remembered as refused: it may still be read by a later form that
   has a checksum, but never by the two forms that have none (Solana, 64 hex).
   1. `0x`/`0X` + 40 hex, 42 characters in all: Ethereum (4).
   2. The ZooBC shape: the ZooBC text form (types 0, 10, 18). A wrong checksum is refused here, finally.
   3. Starts with `bc1`, `tb1` or `bcrt1` (any case): Bitcoin bech32. Witness version 0 with a
      20-byte program is type 7, version 0 with 32 bytes type 8, version 1 with 32 bytes type 9
      (bech32m). Anything else is remembered as refused.
   4. Starts with `1` or `3`, 26 to 35 characters, base58 that decodes to 25 bytes with a valid
      base58check: version byte `0x00` is type 5, `0x05` type 6. Otherwise go on (nothing is
      remembered: a Polkadot address may begin with `1`).
   5. Starts with `addr1` or `ADDR1` (exactly these two spellings) and is longer than 5
      characters: a Cardano address of the main network, bech32 with the prefix `addr`. The first
      byte is the header: its high four bits the kind, its low four bits the network, which must be
      1. Kind 6 with 29 bytes (an enterprise address) is type 13 with bytes 1 to 28, the payment key
      hash. Kind 0 or 2 with 57 bytes (a base address: payment key and stake part) is the SAME
      account, type 13 with bytes 1 to 28: the stake part is dropped, and the tools display the
      account as its enterprise address, bech32 of `0x61` and the 28 bytes. Kinds 1, 3, 5, 7 (a
      script pays), 4 (a pointer), 14 and 15 (a reward address) and every other header or length
      are remembered as refused.
   6. Starts with `T`, 34 characters: Tron. Base58check of 21 bytes with first byte `0x41` is type
      15; otherwise remembered as refused.
   7. Starts with `r`, 25 to 35 characters: Ripple. Base58check in the Ripple alphabet of 21 bytes
      with first byte `0x00` is type 14; otherwise remembered as refused.
   8. Starts with `tz1`: Tezos. Base58check of 23 bytes that begin `06 a1 9f` is type 16; otherwise
      remembered as refused.
   9. A valid SS58 text with a 32-byte account id: Polkadot (12).
   10. Only when nothing was remembered as refused: 32 to 44 characters of base58 that decode to 32
       bytes are a Solana key (11), but only when the text has at least two lower-case letters AND
       at least two upper-case letters. A text in one case (but for at most one letter) is
       refused: a mistyped bech32 address looks like that. `--chain sol` reads such a key.
   11. Only when nothing was remembered as refused: 64 hex is the account of that key (0). (Step 3
       has refused it already when no chain is named, so this is reached with `--chain btc` and the
       like, where the check of step 5 then refuses it.)
   12. Otherwise refused: with what was remembered; or as a Cardano Byron address, a Cardano
       testnet address (`addr_test1`), a Cardano reward address (`stake1`); or as unrecognised.

**The ZooBC shape**: the fourth character is `_` or `-` and the text is longer than four
characters; or the text has exactly 59 significant characters (section 2), begins `ZBC`, `ZBQ` or `ZBS`
(any case) and the 56 after are base32 letters. So a node's name without separators
(`ZNK2BFL…`) has not the ZooBC shape and is refused as unrecognised, and `ZNK_2BFL…` is type 17.

Every refusal is a usage error (exit 2). `recipient_type`, which the tools print, is the account
type's name (`ZooBC`, `Ethereum`, `Bitcoin P2PKH`, `Cardano`, `Node`, …). The tools' own sender is
always a ZooBC account derived from the 32-byte seed.

What the reader of 0.7.2 reads otherwise than the reader the ports had before (all of it in
`vectors/addresses.json`):

| The text | Before | Now |
|---|---|---|
| 64 hex, no chain named | type 0 | refused; `--chain zbc` reads it |
| `ZNK_…` with separators, a right checksum | type 0 | type 17 (and refused where an account is asked, below) |
| `ZNK…` without separators, or parted by spaces | type 0 | refused |
| `11111111111111111111111111111111`, `So11111111111111111111111111111111111111112` (base58 in one case), no chain named | Solana | refused; `--chain sol` reads the first |
| `0x…` in mixed case with a wrong EIP-55 checksum | Ethereum | refused |
| a Cardano base address (`addr1q…`) | refused | Cardano, the account of its payment key |
| `--chain btc` (or `trx`, `xtz`, `sol`, `dot`, `zbc`) with an Ethereum, ZooBC or Bitcoin address of another chain | read by the second reading | refused |
| `--chain eth` with a ZooBC or Bitcoin address | read by the second reading | refused |
| `--chain` with a name that is no chain | refused | read as if no chain were named |

**A node's name is not an account.** The reader yields type 17 for a `ZNK_` text: the node's own
account, which signs the node's duties and receives nothing (`node-keys.md` 5). The tools refuse
such a text where an account is asked, on every chain and with every `--chain`: usage error (exit
2), before anything is asked of a node and before anything is signed, online and offline. Where an account is only
named and nothing is paid to it (the holder and the sender of a sender list, an account of a blocking line) the C++ tools read
the name; the ports refuse it there too. The words are the node's own for the two places the envelope has:

    a node's own account (type 17) receives nothing: name its owner's account        a recipient
    a node's own account (type 17) approves no escrow                                an escrow approver

and for any other account

    this is a node's name, not an account: name its owner's ZBC_ account

A recipient here is the envelope's recipient, whatever the parameter is called (`proposed_sender` of escrow-request, `receiver` of
voucher-claim, the counterparty of decline-escrow-request), the parameters `recipient` and `new_recipient`, and the recipient of a batch's line (behind its `F line N: `). An escrow approver is
`--escrow-approver` and the `approver` of escrow-request. The function that signs a transaction refuses typed bytes of type 17
(they begin `11000000`) in both places too, so that an account from a node's answer or a file is not signed either.

A string is a node's name when its significant characters (section 2) begin with `ZNK`, whatever the
case and the separators, and also when its checksum is wrong; and whatever the reader returns with
type 17 is refused the same way. An account is asked in `recipient`, in the escrow approver, in
every parameter of kind `address`, `address_list` and `split_list`, in a command's own options that
name accounts (`--allow`, `--holder`), and in the library functions that build a body, an escrow or
a transaction from such text. A parameter of kind `key` names a node or a key, not an account, and
takes `ZNK_` text as always (`archival-register`, `archival-unregister`).

Each port has both functions: the reader (`parse_address`, `parseAddress`, `ParseAddress`,
`Address.parse`) and the account reader (`parse_account`, `parseAccount`, `ParseAccount`,
`Address.parseAccount`), which is the reader behind this refusal.

## 4. Vectors

`vectors/addresses.json` lists, for each input string (and `--chain`, when given), whether it is
valid, the account type, the full typed bytes and the `recipient_type` label, produced by running
the C++ tools: the plain decoder. `account_texts` and `account_params` of `vectors/node-keys.json`
hold what is refused where an account is asked. `vectors/keys.json` lists seeds with
their public keys and `ZBC_` / `ZNK_` forms, and BIP-39 wallets with their derived accounts
(`signing.md` section 1).
