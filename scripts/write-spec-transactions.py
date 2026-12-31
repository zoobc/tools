#!/usr/bin/env python3
# SPDX-License-Identifier: MIT
# Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
"""Write spec/transactions/<command>.json, one machine-readable description per transaction type.

The table below is transcribed from the C++ reference (cpp/cmd/zoobc-cli.cpp builders and the
standalone tools in cpp/cmd/); scripts/make-vectors.py then runs the C++ tools on each file's
example and records what they produce, so every description is checked against the reference.
Run from the repository root:  python3 scripts/write-spec-transactions.py
"""
import json, pathlib, sys

OUT = pathlib.Path(__file__).resolve().parent.parent / "spec" / "transactions"
LICENSE = "MIT. Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci"

# ---- helpers to keep the table short ---------------------------------------------------------
def P(name, kind, help, required=True, default=None, min=None, max=None, list=False, env=None, min_bytes=None, max_bytes=None, not_zero=False, zbc_only=False):
    d = {"name": name, "kind": kind, "required": required, "help": help}
    if env: d["env"] = env                  # the variable that holds this private key: '@env' or nothing in its place (cli-contract.md 1)
    if default is not None: d["default"] = default
    if min is not None: d["min"] = min      # the reference refuses values outside [min, max] (usage error)
    if max is not None: d["max"] = max
    if min_bytes is not None: d["min_bytes"] = min_bytes   # ... a text shorter or longer than this, in UTF-8 bytes
    if max_bytes is not None: d["max_bytes"] = max_bytes
    if not_zero: d["not_zero"] = True       # ... the id 0
    if zbc_only: d["zbc_only"] = True       # ... an account that is not a ZooBC one
    if list: d["list"] = True               # a comma-separated list of values of this kind
    return d
def F(name, encoding, source=None, **kw):
    d = {"name": name, "encoding": encoding, "from": source or name}
    d.update(kw)
    return d
KEY = P("sender_privkey", "privkey", "the signing key: 32-byte Ed25519 seed as 64 hex; '-' or omitted = ZBC_KEY")

def T(command, type_code, name, description, params, body, *, binary=None, recipient="none",
      sender_key="sender_privkey", options=("message", "encrypt"), needs_node=False, custom=None,
      example=None, notes=(), rules=(), vector=None, key_param=None):
    """One transaction description. `params` excludes the key, which is always first."""
    key = dict(KEY); key["name"] = sender_key
    if sender_key != "sender_privkey":
        key["help"] = "the signing key (64 hex). Named %s: ZBC_KEY does not apply%s" % (
            sender_key, "; '@env' = ZBC_NODE_KEY, '-' = standard input" if sender_key == "node_privkey" else "; '-' = standard input")
        if sender_key == "node_privkey": key["env"] = "ZBC_NODE_KEY"
    if key_param: key, sender_key = key_param, key_param["name"]   # voucher-claim: the first parameter holds the signing key in another form
    return {
        "license": LICENSE,
        "name": name, "type": type_code, "command": command, "binary": binary,
        "description": description, "sender_key": sender_key, "recipient": recipient,
        "options": list(options), "needs_node": needs_node, "custom": custom,
        "params": [key] + params, "body": body, "example": example or {}, "notes": list(notes),
        # rules: the chain rules whose form this description is (cli-contract.md 9). vector: what the example's vector needs besides
        # the parameters (options, files, another genesis), read by scripts/make-vectors.py and by the ports' tests.
        "rules": list(rules), **({"vector": vector} if vector else {}),
    }

# Example values shared by every file, so the vectors are readable side by side.
A_SELF = "ZBC_L2HLFDOM_VKKKTEXX_C2P2M6LG_EB6ZNKSV_356SJUWW_5QPVHDE7_EFJA3PEX"   # seed 51bae95d…, vector wallet account 0
A_OTHER = "ZBC_2BFLEMTU_FO2KWOQT_NC6UMFPE_43ICESVX_DIAWXL4F_ECRTFSLX_Q43UIV2I"  # seed 11…11
H32 = "1111111111111111111111111111111111111111111111111111111111111111"
H32B = "2222222222222222222222222222222222222222222222222222222222222222"
SEED1 = "1111111111111111111111111111111111111111111111111111111111111111"
SEED2 = "2222222222222222222222222222222222222222222222222222222222222222"
ID8 = F("id", "u64le")
NODE_ARG = ("the node: its private key (64 hex; ed25519:<64 hex> on a chain with typed node keys), or the proof line ZBCNODE1:... "
            "its installer wrote (typed node keys; nothing secret)")
NODE_NAME_TOO = "; the node's ZNK_ name will do"
PUB1 = "d04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737"   # the public key of SEED1
PUB2 = "a09aa5f47a6759802ff955f8dc2d2a14a5c99d23be97f864127ff9383455a4f0"   # the public key of SEED2
KEY_PROOF = ("64 bytes: Ed25519(the %s key's seed, '%s' ‖ the chain's genesis hash (32) ‖ the sender's 36-byte account ‖ the body "
             "before it), or the key_proof given; rule registry_key_proof_of_possession")
KEY_PROOF_NOTES = ["Exactly one of the registered key's private key and key_proof is given; a registration without the proof is refused by the chain "
                   "(rule registry_key_proof_of_possession), and here before signing.",
                   "The proof binds the chain: --genesis v1 is a usage error.",
                   "A private key that is not the registered key's is a usage error; a key_proof the registered key did not make for this "
                   "sender, chain, key, domain and url is exit 10 (verify_failed). Nothing is signed in either case."]
TYPED_BODY = "On a chain with typed node keys the body differs: ../node-keys.md 4."
TYPED_DUTY = "On a chain with typed node keys the node's own account sends it, with fee 0 and no escrow: ../node-keys.md 5."

TX = [
T("send-zbc", 1, "SendZBC", "Send ZBC from the sender to a recipient; optionally escrowed.",
  [P("recipient", "address", "recipient address (ZBC_, 64 hex, or another chain's address)"),
   P("amount", "int64", "amount in atomic units (1 ZBC = 100000000)")],
  [F("amount", "u64le")], binary="zbc-send", recipient="required", options=("message", "encrypt", "escrow", "chain"),
  example={"recipient": A_SELF, "amount": "100000000"},
  notes=["zbc-send also accepts --liquid <minutes>, which makes it a LiquidPayment (type 6) instead."]),

T("liquid-payment", 6, "LiquidPayment", "Stream ZBC (or a token) to a recipient, vesting linearly over complete_minutes.",
  [P("recipient", "address", "recipient address"), P("amount", "int64", "amount (atomic units)"),
   P("complete_minutes", "uint64", "minutes until fully vested"),
   P("token_id", "int64", "token to stream instead of ZBC (--token); 0 = ZBC", required=False, default="0")],
  [F("amount", "u64le"), F("complete_minutes", "u64le"), F("token_id", "u64le", when="token_id != 0")],
  binary="zbc-liquid-pay", recipient="required", example={"recipient": A_OTHER, "amount": "500000000", "complete_minutes": "60"},
  notes=["--token <id> says the same as token_id; two different ones are refused (cli-contract.md 1). zbc-liquid-pay has --token alone."]),

T("liquid-payment-stop", 262, "LiquidPaymentStop", "Stop a liquid payment; the vested part goes to the recipient, the rest back.",
  [P("transaction_id", "int64", "the liquid payment's transaction id (first 8 bytes of its hash, int64 LE; often negative)")],
  [F("transaction_id", "u64le")], binary="zbc-liquid-stop", example={"transaction_id": "-1234567890123456789"}),

T("approve-escrow", 4, "ApprovalEscrow", "Approve (0), reject (1) or expire (2) an escrowed transaction, named by its full hash.",
  [P("approval", "uint32", "0 = approve, 1 = reject, 2 = expire", min=0, max=2), P("transaction_hash", "hex32", "the escrowed transaction's hash, 64 hex")],
  [F("approval", "u32le"), F("transaction_hash", "hex", size=32)], binary="zbc-escrow-approve",
  example={"approval": "0", "transaction_hash": H32},
  notes=["The tool reports escrowed_transaction_hash and transaction_id (int64 of the escrowed hash) next to its own transaction_hash."]),

T("escrow-request", 260, "EscrowRequest", "Recipient-initiated escrow: ask proposed_sender to pay amount through an approver.",
  [P("proposed_sender", "address", "who is asked to pay"), P("amount", "int64", "proposed amount (atomic units)"),
   P("approver", "address", "third-party approver"), P("commission", "int64", "approver commission (atomic units)", required=False, default="0"),
   P("timeout", "int64", "escrow timeout, future Unix seconds"), P("instruction", "string", "instructions", required=False, default=""),
   P("expiry", "uint64", "blocks the request stays open (a block count, not a time); 0 or omitted = the blocks until timeout at 15 s a block", required=False, default="0", max=(1 << 63) - 1)],
  [F("proposed_sender", "address"), F("amount", "u64le"), F("approver", "address"), F("commission", "u64le"),
   F("timeout", "u64le"), F("instruction", "str32"),
   F("expiry", "u64le", computed="the expiry given when it is above 0; else max(1, ceil((timeout - now) / 15)), now = this machine's clock in Unix seconds "
     "(not --timestamp), and a timeout not after now counts as 0 seconds")],
  binary="zbc-escrow-request", recipient="from:proposed_sender", custom="escrow_request",
  example={"proposed_sender": A_OTHER, "amount": "250000000", "approver": A_SELF, "commission": "1000", "timeout": "1800000000", "instruction": "pay on delivery", "expiry": "240"},
  notes=["zbc-escrow-request names its first field requester_privkey; zbc-cli uses sender_privkey (ZBC_KEY applies there).",
         "The envelope's recipient is the proposed sender (the payer), so its wallet is told and its history lists the request.",
         "The request's expiry is a number of BLOCKS: the request closes at its own block's height + expiry. A Unix time here would keep it open for centuries."]),

T("issue-token", 10, "IssueToken", "Issue a token backed by ZBC.",
  [P("symbol", "string", "2-10 upper-case letters or digits, not a reserved symbol"), P("name", "string", "token name"),
   P("decimals", "uint8", "0-8, display only", min=0, max=8), P("supply", "int64", "total supply (atomic, 10^8 per unit)"),
   P("backing", "int64", "ZBC locked as backing (atomic); 0 = unbacked"),
   P("flags", "uint8", "bit0 redeemable, bit1 mintable, bit3 unbacked", required=False, default="1")],
  [F("decimals", "u8"), F("flags", "u8"), F("supply", "u64le"), F("backing", "u64le"), F("symbol", "str16"), F("name", "str16")],
  binary="zbc-token-issue", example={"symbol": "GOLD", "name": "Gold token", "decimals": "2", "supply": "100000000000", "backing": "100000000", "flags": "1"}),
T("transfer-token", 11, "TransferToken", "Transfer a token to a recipient.",
  [P("recipient", "address", "recipient address"), P("token_id", "int64", "token id"), P("amount", "int64", "amount (atomic), > 0", min=1)],
  [F("token_id", "u64le"), F("amount", "u64le")], binary="zbc-token-transfer", recipient="required",
  example={"recipient": A_OTHER, "token_id": "-4611686018427387904", "amount": "500"}),
T("mint-token", 12, "MintToken", "Mint more of a mintable token (adds backing).",
  [P("token_id", "int64", "token id"), P("amount", "int64", "amount (atomic)")],
  [F("token_id", "u64le"), F("amount", "u64le")], binary="zbc-token-mint", example={"token_id": "123456789", "amount": "1000"}),
T("burn-token", 13, "BurnToken", "Burn units of a redeemable token: their share of the backing comes back to you. Any other token is refused.",
  [P("token_id", "int64", "token id"), P("amount", "int64", "amount (atomic)")],
  [F("token_id", "u64le"), F("amount", "u64le")], binary="zbc-token-burn", example={"token_id": "123456789", "amount": "1000"}),
T("finance-token", 14, "FinanceToken", "Top up a token's survival financing; the fee buys persistence.",
  [P("token_id", "int64", "token id"),
   P("amount", "int64", "ZBC (atomic) that buys persistence, above 0; the fee pays the processing", min=1)],
  [F("token_id", "u64le"), F("amount", "u64le")], binary="zbc-token-finance", example={"token_id": "123456789", "amount": "100000000"},
  notes=["Rule uniform_fee_refund: every chain refuses a 8-byte body without the amount."]),

T("swap-create", 18, "CreateSwapOffer", "Offer give_amount of give_token for want_amount of want_token; the give side is held.",
  [P("give_token", "int64", "token to give, 0 = ZBC"), P("give_amount", "int64", "atomic"), P("want_token", "int64", "token wanted, 0 = ZBC"),
   P("want_amount", "int64", "atomic"), P("expiry", "int64", "Unix seconds, 0 = good till cancelled", required=False, default="0"),
   P("counterparty", "address", "the only account that may take the offer, any kind that can sign (empty = an open offer)", required=False, default="")],
  [F("give_token", "u64le"), F("give_amount", "u64le"), F("want_token", "u64le"), F("want_amount", "u64le"), F("expiry", "u64le"),
   F("counterparty", "address32", when="counterparty != ''")],
  binary="zbc-swap-create", example={"give_token": "0", "give_amount": "100000000", "want_token": "123456789", "want_amount": "5000", "expiry": "0", "counterparty": A_OTHER},
  notes=("Node 0.6.0: the counterparty is length-prefixed (u32le) and typed; the node refuses a kind that cannot sign. "
         "zbc-swap-create (the single program) takes no counterparty: an open offer only.",)),
T("swap-accept", 19, "AcceptSwapOffer", "Fill an open swap offer at the terms you name: the offer's give and want, as you saw them.",
  [P("offer_id", "int64", "offer id"), P("give_token", "int64", "the token the maker gives, which you receive (0 = ZBC)"),
   P("give_amount", "int64", "atomic, what you receive, above 0", min=1),
   P("want_token", "int64", "the token the maker wants, which you pay (0 = ZBC)"), P("want_amount", "int64", "atomic, what you pay, above 0", min=1)],
  [F("offer_id", "u64le"), F("give_token", "u64le"), F("give_amount", "u64le"), F("want_token", "u64le"), F("want_amount", "u64le")],
  binary="zbc-swap-accept", example={"offer_id": "42", "give_token": "0", "give_amount": "100000000", "want_token": "123456789", "want_amount": "5000"},
  notes=["Rule swap_accept_terms: the chain fills the offer only while it still holds exactly these terms (40-byte body)."]),
T("swap-cancel", 20, "CancelSwapOffer", "Cancel your open swap offer; the held amount is refunded.", [P("offer_id", "int64", "offer id")], [F("offer_id", "u64le")], binary="zbc-swap-cancel", example={"offer_id": "42"}),
T("market-create", 21, "CreateMarket", "Open a (base, quote) order-book market, paying a rent deposit.",
  [P("base_token", "int64", "base token, 0 = ZBC"), P("quote_token", "int64", "quote token, 0 = ZBC"), P("deposit", "int64", "rent deposit (atomic)", required=False, default="0")],
  [F("base_token", "u64le"), F("quote_token", "u64le"), F("deposit", "u64le")], binary="zbc-market-create", example={"base_token": "123456789", "quote_token": "0", "deposit": "100000000"}),
T("order-place", 22, "PlaceOrder", "Place a limit or market order on a market.",
  [P("market_id", "int64", "market id"), P("side", "uint8", "0 = buy, 1 = sell", max=1), P("price", "int64", "quote per base, scaled by 10^8"),
   P("amount", "int64", "base amount (atomic)"), P("flags", "uint8", "bit0 market order, bit1 post-only", required=False, default="0"),
   P("expiry", "int64", "Unix seconds, 0 = good till cancelled", required=False, default="0")],
  [F("market_id", "u64le"), F("side", "u8"), F("price", "u64le"), F("amount", "u64le"), F("flags", "u8"), F("expiry", "u64le")],
  binary="zbc-order-place", example={"market_id": "7", "side": "0", "price": "150000000", "amount": "1000", "flags": "0", "expiry": "0"}),
T("order-cancel", 23, "CancelOrder", "Cancel a resting order; the held remainder is refunded.", [P("order_id", "int64", "order id")], [F("order_id", "u64le")], binary="zbc-order-cancel", example={"order_id": "99"}),

T("app-create", 24, "CreateApp", "Open an on-chain app (game): type, stake, seats, optional params and opponent.",
  [P("app_type", "uint8", "1 tic-tac-toe, 3 connect-4, 6 gomoku, 16 dice, 17 coin flip"), P("stake_token", "int64", "0 = ZBC"),
   P("stake_amount", "int64", "stake (atomic)"), P("seats", "uint8", "2 = player vs player, 1 = solo", required=False, default="2"),
   P("params_hex", "hexbytes", "app parameters (solo bet, e.g. coin flip choice '00')", required=False, default=""),
   P("opponent", "address", "the invited opponent, any kind that can sign (an open seat if empty)", required=False, default="")],
  [F("app_type", "u8"), F("stake_token", "u64le"), F("stake_amount", "u64le"), F("seats", "u8"), F("params_hex", "hex16"), F("opponent", "address32", when="opponent != ''")],
  binary="zbc-app-create", example={"app_type": "1", "stake_token": "0", "stake_amount": "100000000", "seats": "2", "params_hex": "", "opponent": A_OTHER},
  notes=["zbc-app-create takes (app_type, stake_token, stake_amount, seats, channel) and cannot pass params or an opponent."]),
T("app-join", 25, "JoinApp", "Join an open app seat, locking an equal stake.", [P("app_id", "int64", "app id")], [F("app_id", "u64le")], binary="zbc-app-join", example={"app_id": "5"}),
T("app-move", 26, "AppMove", "Submit one move.", [P("app_id", "int64", "app id"), P("move_hex", "hexbytes", "move bytes, e.g. tic-tac-toe cell 4 = '04'")],
  [F("app_id", "u64le"), F("move_hex", "hex16")], binary="zbc-app-move", example={"app_id": "5", "move_hex": "04"}),
T("app-resign", 27, "ResignApp", "Resign; your stake share goes to the opponent(s).", [P("app_id", "int64", "app id")], [F("app_id", "u64le")], binary="zbc-app-resign", example={"app_id": "5"}),
T("app-claim", 28, "ClaimAppTimeout", "Claim the win when an opponent missed the per-move deadline.", [P("app_id", "int64", "app id")], [F("app_id", "u64le")], binary="zbc-app-claim", example={"app_id": "5"}),
T("app-settle", 39, "SettleApp", "Settle a two-seat tic-tac-toe state channel: replay the signed moves on chain.",
  [P("app_id", "int64", "the channel app id"), P("p0_privkey", "privkey", "seat 0 key, signs seat 0 vouchers"), P("p1_privkey", "privkey", "seat 1 key"),
   P("opening_turn", "uint8", "seat that moves first, 0 or 1", required=False, default="0", min=0, max=1), P("moves", "string", "cells in play order, comma-separated, e.g. 0,3,1,4,2")],
  [F("app_id", "u64le"), F("count", "u32le", "moves", computed="number of moves"), F("final_seq", "u32le", "moves", computed="number of moves"),
   F("entries", "custom", "moves", computed="per move: seat u8, move_bytes hex16, 64-byte voucher signature = Ed25519(seat key, SHA3-256(app_id u64le ‖ seq u32le ‖ SHA3-256(9-byte board before the move) ‖ move_bytes)); the board marks cells with seat+1")],
  binary="zbc-app-settle", custom="settle", example={"app_id": "5", "p0_privkey": SEED1, "p1_privkey": SEED2, "opening_turn": "0", "moves": "0,3,1,4,2"}),

T("create-trigger", 15, "CreateTrigger", "Lock amount now and send it to recipient at fire_height, or when an oracle event resolves.",
  [P("recipient", "address", "where the scheduled SendZBC pays"), P("fire_height", "int64", "future block height"),
   P("amount", "int64", "atomic ZBC locked now"), P("event_id", "string", "oracle event id; when set the trigger fires on the event", required=False, default="")],
  [F("fire_height", "u64le"), F("amount", "u64le"), F("event_id", "str32", when="event_id != ''")],
  binary="zbc-trigger-create", recipient="required", example={"recipient": A_OTHER, "fire_height": "100000", "amount": "100000000", "event_id": ""}),
T("cancel-trigger", 16, "CancelTrigger", "Cancel a pending trigger you own; the locked amount is refunded.", [P("trigger_id", "int64", "trigger id")], [F("trigger_id", "u64le")], binary="zbc-trigger-cancel", example={"trigger_id": "77"}),
T("attest-event", 17, "AttestEvent", "Oracle attestation of an external (event_id, value) by an authorised node account.",
  [P("event_id", "string", "external event id", min_bytes=1), P("value", "string", "attested value")],
  [F("event_id", "str32"), F("value", "str32")], binary="zbc-event-attest", example={"event_id": "match-2026-09-16", "value": "home"},
  notes=["On a chain with typed node keys a node sends it from its own account, with fee 0 and no escrow (../node-keys.md 5); an ordinary account may send it too, and pays."]),

T("add-prepaid-storage", 9, "AddPrepaidStorage", "Fund the account's prepaid storage balance (dataset rent).", [P("amount", "int64", "atomic ZBC")], [F("amount", "u64le")], binary="zbc-storage-prepay", example={"amount": "100000000"}),
T("dfs-create-file", 8, "DFSCreateFile", "Create an on-chain file at path with the given content (up to 64 KB).",
  [P("path", "string", "absolute path, e.g. /docs/readme.txt"), P("content_file", "file", "local file whose bytes become the content")],
  [F("path", "str32"), F("content", "bytes32", "content_file", computed="the file's bytes")], binary="zbc-dfs-create-file",
  example={"path": "/docs/hello.txt", "content_file": "<a file containing the 12 bytes 'hello zoobc\\n'>"}),
T("store-file", 40, "StoreFile", "Anchor a decentralised-storage manifest (root and piece ids) with a rent deposit.",
  [P("file_root", "string", "'auto' (computed here), or the manifest root (64 hex) as the upload route returns it"),
   P("total_size", "int64", "file size in bytes: above (count - 1) MiB and at most count MiB, count = the number of pieces"),
   P("piece_size", "uint32", "piece size in bytes: 1048576 (1 MiB)"),
   P("deposit", "int64", "rent deposit (atomic): at least one period's rent"), P("piece_ids", "hexbytes", "piece id hashes concatenated, count x 32 bytes")],
  [F("file_root", "custom", computed="32 bytes: SHA3-256('ZBC-STORED-FILE' (15 ASCII bytes) ‖ the manifest root (32) ‖ u8 36 ‖ the sender's 36-byte account ‖ "
     "the access block exactly as the body ends with it (nothing when there is none)); the manifest root = SHA3-256(piece_size u32le ‖ total_size u64le ‖ piece_ids)"),
   F("total_size", "u64le"), F("piece_size", "u32le"), F("deposit", "u64le"),
   F("piece_count", "u32le", "piece_ids", computed="len(piece_ids) / 32"), F("piece_ids", "hex"),
   F("access", "custom", computed="nothing without --private and --allow; else u8 flags (bit0 = --private, bit1 = an allow list follows), then with --allow: "
     "u8 count ‖ per address: u8 length ‖ the typed address bytes, in the order given")],
  custom="store_file", options=("message", "encrypt", "private", "allow"), rules=("stored_file_size_bound", "stored_file_owner_root"),
  example={"file_root": "auto", "total_size": "1500000", "piece_size": "1048576", "deposit": "100000000", "piece_ids": H32 + H32B},
  notes=["Rule stored_file_size_bound: piece_size must be 1048576, piece_ids a non-empty multiple of 32 bytes of at most 100000 pieces, and "
         "(count - 1) x 1048576 < total_size <= count x 1048576. Anything else is a usage error.",
         "Rule stored_file_owner_root: the body's first 32 bytes are the owner-bound root, not the manifest root. file_root is 'auto' (or 'AUTO'), "
         "or the manifest root as 64 hex, which must equal the one computed from these pieces (usage error otherwise).",
         "--private: the node serves the pieces to the owner alone. --allow <a,b,...>: also to these accounts, 1 to 16 of them, comma separated "
         "(a node's name is refused as everywhere). Neither is encryption. With neither the body carries no access block.",
         "The output names file_root (the owner-bound root), manifest_root, root_form, piece_count, and access / allow when given."]),

T("setup-dataset", 3, "SetupAccountDataset", "Set a key-value property on an account (the recipient is the subject); with a dataset's ZBS_ address as the recipient, write a record into that dataset.",
  [P("recipient", "address", "dataset subject address"), P("property", "string", "key"), P("value", "string", "value", min_bytes=1)],
  [F("property", "str32"), F("value", "str32")],
  binary="zbc-dataset-setup", recipient="required", example={"recipient": A_OTHER, "property": "role", "value": "tester"},
  notes=("Node 0.6.0: the body is property and value only; the setter and subject accounts that used to follow are gone (the envelope carries both).",)),
T("remove-dataset", 259, "RemoveAccountDataset", "Remove a key-value property (or your record of a dataset at its ZBS_ address); same body layout as setup-dataset.",
  [P("recipient", "address", "dataset subject address"), P("property", "string", "key"), P("value", "string", "value")],
  [F("property", "str32"), F("value", "str32")],
  binary="zbc-dataset-remove", recipient="required", example={"recipient": A_OTHER, "property": "role", "value": "tester"},
  notes=("Node 0.6.0: the body is property and value only (the node does not compare the value); the setter and subject accounts that used to follow are gone.",)),
T("transfer-dataset", 42, "TransferDataset", "Propose transferring a dataset object to a new owner.",
  [P("object_id", "hex32", "dataset object id = the creating transaction hash"), P("new_owner", "address", "new owner")],
  [F("object_id", "hex", size=32), F("new_owner", "address")], example={"object_id": H32, "new_owner": A_OTHER}),
T("set-split-policy", 54, "SetSplitPolicy",
  "Forward every incoming credit of the sender's own account to up to 10 recipients by share. "
  "Shares are basis points and may sum below 10000: what they do not cover stays in the account, "
  "and so does anything too small to divide. Tokens split the same way. A forwarded share is a plain "
  "credit, so a recipient's own policy does not cascade. An empty list clears the policy.",
  [P("recipients", "split_list", "ADDRESS=PERCENT, comma separated (max 10); 'clear' or empty removes the policy")],
  [F("recipients", "split_list8")], binary="zbc-split-policy",
  example={"recipients": A_OTHER + "=70," + A_SELF + "=29.5"},
  notes=("Consensus: accepted only by a chain launched with node v0.4.5 or later.",
         "Also zbc-cli set-split-policy.",
         "The account cannot be its own recipient; leave the share unassigned instead.")),

T("accept-dataset", 44, "AcceptDataset", "Accept a pending dataset transfer.", [P("object_id", "hex32", "dataset object id")], [F("object_id", "hex", size=32)], example={"object_id": H32}),
T("delete-dataset", 45, "DeleteDataset", "Vote to delete a dataset (its owner, or a funder with money left on it); it goes when the votes hold more than half of that money, its deposit to the longevity pool.", [P("object_id", "hex32", "dataset object id")], [F("object_id", "hex", size=32)], example={"object_id": H32}),
T("set-dataset-policy", 43, "SetDatasetPolicy", "Set a dataset's mode (owner only): 0 private (only the owner writes), 1 open (anyone writes, each in its own keys), 2 public (anyone writes, one shared key space), 3 public and final (as public, and the mode never changes again).",
  [P("object_id", "hex32", "dataset object id"), P("mode", "uint8", "0 private, 1 open, 2 public, 3 public and final", min=0, max=3)],
  [F("object_id", "hex", size=32), F("mode", "u8")],
  example={"object_id": H32, "mode": "1"}),

T("scheduled-transfer", 29, "ScheduledTransfer", "Recurring or vested transfers to a recipient.",
  [P("recipient", "address", "paid on each fire"), P("token_id", "int64", "0 = ZBC", required=False, default="0"),
   P("per_fire_amount", "int64", "amount per fire (atomic), > 0"), P("interval_seconds", "int64", "seconds between fires", required=False, default="0"),
   P("remaining_fires", "uint32", "number of fires, >= 1", max=(1 << 31) - 1), P("cliff_seconds", "int64", "delay before the first fire", required=False, default="0"),
   P("funding_mode", "uint8", "0 pre-lock now, 1 pull at fire", required=False, default="0", max=1), P("cancel_policy", "uint8", "0 or 1", required=False, default="0", max=1),
   P("end_time", "int64", "Unix-seconds cutoff, 0 = none", required=False, default="0")],
  [F("token_id", "u64le"), F("per_fire_amount", "u64le"), F("interval_seconds", "u64le"), F("remaining_fires", "u32le"), F("cliff_seconds", "u64le"),
   F("funding_mode", "u8"), F("cancel_policy", "u8"), F("end_time", "u64le"), F("reserved", "literal", value="00")],
  recipient="required", example={"recipient": A_OTHER, "token_id": "0", "per_fire_amount": "100000000", "interval_seconds": "86400", "remaining_fires": "3", "cliff_seconds": "0", "funding_mode": "0", "cancel_policy": "0", "end_time": "0"}),
T("cancel-schedule", 30, "CancelSchedule", "Cancel a scheduled transfer (sender) or decline it (recipient).", [P("schedule_id", "int64", "schedule id")], [F("schedule_id", "u64le")], example={"schedule_id": "11"}),
T("reassign-schedule", 31, "ReassignSchedule", "Redirect a schedule's future fires to a new recipient.",
  [P("schedule_id", "int64", "schedule id"), P("new_recipient", "address", "new recipient")],
  [F("schedule_id", "u64le"), F("new_recipient", "address")], example={"schedule_id": "11", "new_recipient": A_OTHER}),

T("fee-vote-commit", 7, "FeeVoteCommitment", "Commit a hashed fee vote during the commit phase.", [P("vote_hash", "hex32", "32-byte vote hash")], [F("vote_hash", "hex", size=32)], binary="zbc-fee-vote-commit", example={"vote_hash": H32}, notes=[TYPED_DUTY]),
T("fee-vote-reveal", 263, "FeeVoteReveal", "Reveal the fee vote during the reveal phase; the body carries the sender's signature over the 44 vote bytes.",
  [P("recent_block_hash", "hex32", "reference block hash"), P("recent_block_height", "uint32", "reference block height"), P("fee_vote", "int64", "proposed fee multiplier")],
  [F("recent_block_hash", "hex", size=32), F("recent_block_height", "u32le"), F("fee_vote", "u64le"),
   F("voter_signature", "bytes32", computed="u32le length (64) then Ed25519(sender seed, the 44 bytes above), no tag")],
  binary="zbc-fee-vote-reveal", custom="voter_signature", example={"recent_block_hash": H32, "recent_block_height": "1000", "fee_vote": "3"}, notes=[TYPED_DUTY, TYPED_BODY]),
T("governance-vote", 51, "SetConsensusParam", "A registry node votes a value for a governable parameter (at the snapshot cycle's end it becomes the average over the counted registry nodes; a vote counts within +20 % / half of today's value).",
  [P("parameter", "string", "parameter name"), P("value", "int64", "the value voted for, raw units")],
  [F("parameter", "str32"), F("value", "u64le")], binary="zbc-governance-vote", sender_key="node_privkey",
  example={"parameter": "min_fee", "value": "2500000"}, notes=["No zbc-cli subcommand; the node's own key signs.", TYPED_DUTY]),

T("fund-longevity", 52, "FundLongevity", "Attach a rent deposit to a transaction so pruning keeps it.",
  [P("target_tx_id", "int64", "the transaction to keep, as its int64 id"), P("amount", "int64", "deposit (atomic), minimum 0.1 ZBC"),
   P("target_height", "uint32", "block height of the target (GET /api/v1/longevity/quote: state_target_height); omit both target fields to take them from the node", required=False),
   P("target_bytes", "int64", "billable size of the target: body + message bytes (quote: state_target_bytes)", required=False)],
  [F("target_tx_id", "u64le"), F("amount", "u64le"), F("target_height", "u32le"), F("target_bytes", "u64le")], binary="zbc-fund-longevity",
  example={"target_tx_id": "-1234567890123456789", "amount": "10000000", "target_height": "1200", "target_bytes": "256"},
  notes=["No zbc-cli subcommand.", "The body states the target's height and billable size (rule longevity_stated_target, in force from block 0 on the relaunched chains); a node that predates the rule takes the 16-byte body without them."]),
T("multisig", 5, "MultiSignature", "N-of-M multisig SendZBC: the inner transaction plus the participant signatures gathered so far.",
  [P("participants", "address_list", "comma-separated participant addresses"), P("min_signatures", "uint32", "signatures required (N of M)"),
   P("nonce", "int64", "multisig account nonce", required=False, default="0", min_bytes=1), P("signer_privkeys", "privkey", "comma-separated participant keys that sign now", list=True),
   P("recipient", "address", "inner SendZBC recipient"), P("amount", "int64", "inner amount (atomic)"), P("inner_fee", "int64", "inner fee (atomic); empty = the node's price for the inner payment, at least 10000000. A second signer gives the same inner_fee and --timestamp", required=False)],
  [F("info_present", "literal", value="01000000"), F("min_signatures", "u32le"), F("nonce", "u64le"),
   F("participant_count", "u32le", "participants", computed="number of participants"), F("participants", "address_list", computed="each 36-byte address, in the order given"),
   F("inner", "bytes32", computed="the inner unsigned SendZBC envelope: sender = 36-byte address whose 32-byte key is the multisig address, timestamp = --timestamp or now, fee = inner_fee, body = amount u64le, no escrow, no message"),
   F("signatures_present", "literal", value="01000000"), F("inner_hash", "hex", size=32, computed="SHA3-256(inner) (bare, no tag)"),
   F("signature_count", "u32le", computed="number of signer keys"),
   F("signatures", "custom", computed="sorted by the signer's 36-byte address hex: address (36) ‖ u32le 64 ‖ Ed25519(signer seed, participant digest), "
     "participant digest = SHA3-256('ZBC-MSIG' (8 ASCII bytes) ‖ the chain's genesis hash (32) ‖ the multisig address (32) ‖ the inner bytes)")],
  binary="zbc-multisig", custom="multisig", rules=("multisig_participant_tag",),
  example={"participants": A_SELF + "," + A_OTHER, "min_signatures": "1", "nonce": "0", "signer_privkeys": SEED1, "recipient": A_OTHER, "amount": "1000", "inner_fee": "10000000"},
  notes=["multisig address = SHA3-256(min_signatures u32le ‖ nonce u64le ‖ count u32le ‖ the participant addresses sorted bytewise).",
         "The multisig account must be funded (send ZBC to its ZBC_ form) before the inner transaction can execute.",
         "The inner fee has no default of its own (api.md 3c): left empty, the node is asked GET /api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0 "
         "once the chain is known, and the higher of 10000000 and its answer is signed; a typed one stands and nothing is asked for it; with --offline, or without an answer, 10000000 is signed and standard error says that it is assumed.",
         "The answer names inner_fee and inner_timestamp, with inner_tx_hash, also when the send did not succeed: a second signer gives both again (the inner fee, --timestamp) "
         "and so signs the same inner transaction.",
         "Rule multisig_participant_tag: a participant signs the participant digest, which binds the chain and the multisig account, never the "
         "ordinary transaction digest of the inner bytes. So --genesis v1 is a usage error: the chain's genesis hash is needed.",
         "inner_hash stays SHA3-256 of the inner bytes: it is the key the chain collects the signatures under, not what is signed.",
         "The output names digest_form \"participant\" and participant_digest (hex)."]),

T("register-node", 2, "NodeRegistration", "Register a node with a locked stake; the owner proves control of the node key.",
  [P("node_privkey", "privkey", NODE_ARG, env="ZBC_NODE_KEY"), P("locked_balance", "int64", "stake to lock (atomic)")],
  [F("node_public_key", "pubkey_of_key", "node_privkey"), F("owner", "sender_address", computed="the owner's 36-byte account"), F("locked_balance", "u64le"),
   F("proof_of_ownership", "custom", computed="136 bytes: owner address (36) ‖ latest block hash (32) ‖ latest block height u32le ‖ Ed25519(node seed, those 72 bytes); block from GET /api/v1/blocks/latest")],
  binary="zbc-node-register", needs_node=True, custom="proof_of_ownership", example={"node_privkey": SEED2, "locked_balance": "100000000000"},
  notes=["zbc-node-register takes (node_privkey, owner_privkey, locked_balance): node key first, then the owner key that signs.", TYPED_BODY]),
T("update-node", 258, "NodeRegistrationUpdate", "Change a node registration's locked balance, or the node's key (typed node keys).",
  [P("node_privkey", "privkey", NODE_ARG + "; in a key change the node's ZNK_ name will do", env="ZBC_NODE_KEY"), P("locked_balance", "int64", "new stake (atomic); in a key change the present stake, or 0 for a node that locks nothing"),
   P("new_node_privkey", "privkey", "typed node keys only, to change the node's key: the new key as ed25519:<64 hex>, or the proof line ZBCNODE1:... made with the new key for this owner. "
     "The replaced key can never be used again. ZBC_NEW_NODE_KEY is read only for @env", required=False, env="ZBC_NEW_NODE_KEY")],
  [F("node_public_key", "pubkey_of_key", "node_privkey"), F("locked_balance", "u64le"), F("proof_of_ownership", "custom", computed="as register-node")],
  binary="zbc-node-update", needs_node=True, custom="proof_of_ownership", example={"node_privkey": SEED2, "locked_balance": "200000000000"},
  notes=["zbc-node-update takes (node_privkey, owner_privkey, new_locked_balance).", TYPED_BODY,
         "new_node_privkey changes the node's key: ../node-keys.md 9. It is no part of the body on a chain with bare node keys."]),
T("claim-node", 770, "ClaimNodeRegistration",
  "Claim a node's lock: the owner's own claim is an exit (as remove-node); another account's claim, proved by the node key, "
  "executes 40,320 blocks later unless the owner removes the node first (a claim on a leaving node is void).",
  [P("node_privkey", "privkey", NODE_ARG, env="ZBC_NODE_KEY")],
  [F("node_public_key", "pubkey_of_key", "node_privkey"), F("proof_of_ownership", "custom", computed="as register-node")],
  binary="zbc-node-claim", needs_node=True, custom="proof_of_ownership", example={"node_privkey": SEED2},
  notes=["zbc-node-claim takes (node_privkey, owner_privkey).",
         "The envelope's recipient is the node's owner account, read from GET /api/v1/nodes (the entry whose node_public_key is "
         "the node key in lower-case hex; its account_address is the typed account in hex). A node key not in that list, or "
         "listed with no owner, is an error (exit 1).",
         "When the signer is not the owner, the message is the claim notice \"Claim on your node <node key hex>. It executes D "
         "blocks after the block that carries this claim, unless you remove the node with your owner key.\" D is the chain's wait, "
         "the member node_claim_delay_blocks of GET /api/v1/blockchain/fee-params when it is a whole number above 0, else 40320, "
         "written with a comma between groups of three digits (40,320). The notice names no block number: the block that carries "
         "the claim is not known when it is signed. It replaces --message (and --encrypt seals it to the owner). The owner's own "
         "claim carries no message.", TYPED_BODY]),
T("remove-node", 514, "RemoveNodeRegistration", "Remove a node from the registry; the locked balance returns to the owner.",
  [P("node_privkey", "privkey", NODE_ARG + NODE_NAME_TOO, env="ZBC_NODE_KEY")],
  [F("node_public_key", "pubkey_of_key", "node_privkey")], binary="zbc-node-remove", example={"node_privkey": SEED2},
  notes=["zbc-node-remove takes (node_privkey, owner_privkey).", TYPED_BODY]),

T("register-gateway", 36, "RegisterGateway", "Announce a gateway you run, locking the registration stake.",
  [P("gateway_key", "key", "gateway public key: 64 hex or ZBG_ address"), P("domain", "string", "public domain, 1-256 bytes", min_bytes=1, max_bytes=256), P("url", "string", "base URL", min_bytes=1),
   P("gateway_privkey", "privkey", "the gateway key's own private key (64 hex), which signs the registration", required=False, env="ZBC_REGISTERED_KEY"),
   P("key_proof", "hexbytes", "instead of gateway_privkey: the 64-byte proof the gateway key made for this registration, 128 hex", required=False)],
  [F("gateway_key", "key32"), F("domain", "str32"), F("url", "str32"), F("key_proof", "custom", computed=KEY_PROOF % ("gateway", "ZBC-REGISTER-GATEWAY"))],
  binary="zbc-gateway-register", sender_key="sender_privkey", custom="key_proof", rules=("registry_key_proof_of_possession",),
  example={"gateway_key": PUB2, "domain": "gw.example.org", "url": "https://gw.example.org", "gateway_privkey": SEED2},
  notes=["zbc-gateway-register names its first field owner_privkey."] + KEY_PROOF_NOTES),
T("unregister-gateway", 38, "UnregisterGateway", "Withdraw a gateway you registered; the stake is refunded.",
  [P("gateway_key", "key", "gateway public key")], [F("gateway_key", "key32")], binary="zbc-gateway-unregister", example={"gateway_key": H32B},
  notes=["zbc-gateway-unregister names its first field owner_privkey."]),
T("gateway-heartbeat", 37, "GatewayHeartbeat", "Liveness proof signed by the gateway key over a recent block; any account may relay it.",
  [P("gateway_privkey", "privkey", "the gateway's own private key", env="ZBC_REGISTERED_KEY"), P("reference_height", "uint32", "height of a recent confirmed block"), P("reference_block_hash", "hex32", "that block's hash")],
  [F("gateway_key", "pubkey_of_key", "gateway_privkey"), F("reference_height", "u32le"), F("reference_block_hash", "hex", size=32),
   F("signature", "hex", size=64, computed="Ed25519(gateway seed, the 68 bytes above), no tag")],
  custom="gateway_signature", example={"gateway_privkey": SEED2, "reference_height": "41154", "reference_block_hash": H32}),
T("archival-register", 46, "RegisterArchival", "Announce a registered node as archival: it serves history and the read API.",
  [P("node_public_key", "key", "the node's ZNK_ address or 64 hex"), P("domain", "string", "public domain", min_bytes=1), P("url", "string", "public API base URL", min_bytes=1)],
  [F("node_public_key", "key32"), F("domain", "str32"), F("url", "str32")], binary="zbc-archival-register", sender_key="owner_privkey",
  example={"node_public_key": H32B, "domain": "archive.example.org", "url": "https://archive.example.org"}, notes=["No zbc-cli subcommand."]),
T("archival-unregister", 47, "UnregisterArchival", "Withdraw an archival announcement; the node stays registered.",
  [P("node_public_key", "key", "the node's ZNK_ address or 64 hex")], [F("node_public_key", "key32")], binary="zbc-archival-unregister", sender_key="owner_privkey",
  example={"node_public_key": H32B}, notes=["No zbc-cli subcommand."]),
T("register-relay", 48, "RegisterRelay", "Announce a relay a gateway runs.",
  [P("relay_key", "key", "the relay's ZBR_ address or 64 hex"), P("gateway_key", "key", "the ZBG_ address or 64 hex of the gateway it serves"), P("domain", "string", "public domain, 1-256 bytes", min_bytes=1, max_bytes=256), P("url", "string", "base URL", min_bytes=1),
   P("relay_privkey", "privkey", "the relay key's own private key (64 hex), which signs the registration", required=False, env="ZBC_REGISTERED_KEY"),
   P("key_proof", "hexbytes", "instead of relay_privkey: the 64-byte proof the relay key made for this registration, 128 hex", required=False)],
  [F("relay_key", "key32"), F("gateway_key", "key32"), F("domain", "str32"), F("url", "str32"), F("key_proof", "custom", computed=KEY_PROOF % ("relay", "ZBC-REGISTER-RELAY"))],
  binary="zbc-relay-register", custom="key_proof", rules=("registry_key_proof_of_possession",),
  example={"relay_key": PUB1, "gateway_key": H32B, "domain": "relay.example.org", "url": "https://relay.example.org", "relay_privkey": SEED1},
  notes=["Named relay-register until the ports followed the 0.7.2 tools; the single program is still zbc-relay-register, which names its first field owner_privkey."] + KEY_PROOF_NOTES),
T("relay-unregister", 49, "UnregisterRelay", "Withdraw a relay announcement.",
  [P("relay_key", "key", "the relay's ZBR_ address or 64 hex")], [F("relay_key", "key32")], binary="zbc-relay-unregister", sender_key="owner_privkey",
  example={"relay_key": H32}, notes=["No zbc-cli subcommand."]),

T("register-release", 32, "RegisterRelease", "Publish a signed binary release (release authority only).",
  [P("version", "string", "release version, 1-256 bytes", min_bytes=1, max_bytes=256), P("manifest_hash", "hex32", "manifest hash"), P("release_address", "address", "the release's on-chain address")],
  [F("version", "str32"), F("manifest_hash", "hex", size=32), F("release_address", "address")],
  example={"version": "0.4.2", "manifest_hash": H32, "release_address": A_OTHER}),
T("revoke-release", 35, "RevokeRelease", "Revoke a published release.", [P("version", "string", "version to revoke", min_bytes=1, max_bytes=256)], [F("version", "str32")], example={"version": "0.4.2"}),
T("release-authority-propose", 33, "ReleaseAuthorityPropose", "Propose handing the release authority to another account.",
  [P("new_authority", "address", "proposed new authority, a ZooBC account", zbc_only=True)], [F("new_authority", "address")], example={"new_authority": A_OTHER}),
T("release-authority-accept", 34, "ReleaseAuthorityAccept", "Accept a pending release-authority handover. Empty body.", [], [], example={}),
T("close-longevity", 309, "CloseLongevity", "Close the longevity record of a transaction you sent; the remaining deposit goes to the longevity node pool.",
  [P("target_tx_id", "int64", "the transaction whose record to close, as its int64 id (not 0)", not_zero=True)], [F("target_tx_id", "u64le")], binary="zbc-close-longevity",
  example={"target_tx_id": "-1234567890123456789"},
  notes=["Also zbc-cli close-longevity.", "Only the target's owner may close it (the account that sent it; for a group member, any member of that group).",
         "Nothing is refunded: the owner's own survival and every top-up alike go to the longevity node pool (rule survival_field)."]),

T("unlink-account", 56, "UnlinkAccount", "Remove a member address from the sender's account group, or leave it. It takes nothing with it.",
  [P("member", "address", "the address leaving the group (your own to leave; any member if you are the controller)")],
  [F("version", "literal", value="01"), F("member", "address8")],
  example={"member": A_OTHER},
  notes=["zbc-cli unlink-account; no single program.", "Rule account_groups: accepted from its activation height."]),
T("set-member-permissions", 57, "SetMemberPermissions", "Set what a member of the sender's account group may spend (controller only).",
  [P("member", "address", "the member address"), P("flags", "uint8", "1 = may spend, 3 = may spend and move tokens, 0 = receive only", min=0, max=3),
   P("spend_limit", "int64", "atomic ZBC per period (0 = no limit)", required=False, default="0"),
   P("period_blocks", "uint32", "blocks per limit window (required when spend_limit > 0)", required=False, default="0")],
  [F("version", "literal", value="01"), F("member", "address8"), F("flags", "u8"), F("spend_limit", "u64le"), F("period_blocks", "u32le")],
  example={"member": A_OTHER, "flags": "1", "spend_limit": "100000000", "period_blocks": "5760"},
  notes=["zbc-cli set-member-permissions; no single program.", "Rule account_groups: accepted from its activation height.",
         "A spend_limit above 0 with period_blocks 0 is refused (commands.md 1)."]),

# ---- the commands of 0.7.2 ---------------------------------------------------------------------
# What a row cannot say (the words of a refusal, what is read from a node, a file's form) is in spec/commands.md, by section.
T("send-message", 0, "Empty", "Send a message to a recipient, with no other effect.",
  [P("recipient", "address", "recipient address")], [], recipient="required", options=("message", "encrypt", "chain"), custom="send_message",
  example={"recipient": A_OTHER}, vector={"message": "hello zoobc"},
  notes=["commands.md 2. --message is required (usage error without it); --encrypt seals it to the recipient.", "The body is empty."]),

T("send-zbc-batch", 257, "SendZBCBatch", "Send ZBC to many recipients from a file, 25 payments in one transaction.",
  [P("file", "file", "path of a file of `recipient,amount` lines")],
  [F("count", "custom", computed="u16le: the payments in this transaction, 1 to 25"),
   F("payments", "custom", computed="per payment: u8 length ‖ the typed address bytes ‖ amount u64le")],
  options=("message", "chain"), custom="batch", vector={"file": "commands.json"}, example={"file": "<a file of recipient,amount lines>"},
  notes=["commands.md 3: the file's form, the refusals, the split into transactions, the fee per payment, the one answer.",
         "Its vectors are in commands.json."]),
T("transfer-token-batch", 267, "TransferTokenBatch", "Transfer tokens to many recipients from a file, 32 transfers in one transaction.",
  [P("file", "file", "path of a file of `token_id,recipient,amount` lines")],
  [F("count", "custom", computed="u16le: the transfers in this transaction, 1 to 32"),
   F("transfers", "custom", computed="per transfer: token id u64le ‖ u8 length ‖ the typed address bytes ‖ amount u64le")],
  options=("message", "chain"), custom="batch", vector={"file": "commands.json"}, example={"file": "<a file of token_id,recipient,amount lines>"},
  notes=["commands.md 3.", "Its vectors are in commands.json."]),

T("voucher-create", 63, "CreateVoucher", "Make 1 to 100 vouchers in one transaction, each held under a fresh claim key and claimed once before its end.",
  [P("count", "uint32", "how many vouchers", min=1, max=100),
   P("amount", "int64", "per voucher, atomic: ZBC (at least 10000000 = 0.1 ZBC), or units of the token (a multiple of its step)"),
   P("lifetime_blocks", "uint32", "blocks until a voucher ends and goes back to you (30 days is 172800)", min=1, max=2102400),
   P("token_id", "int64", "what the vouchers hold: 0 = ZBC, or a genesis coin's or user token's id", required=False, default="0")],
  [F("lifetime_blocks", "u32le"), F("count", "u16le"), F("token_id", "u64le", when="token_id != 0"),
   F("entries", "custom", computed="per voucher: its claim key's 32-byte public key ‖ amount u64le")],
  options=("message", "qr-file"), custom="voucher_create", vector={"file": "commands.json"}, example={"count": "2", "amount": "10000000", "lifetime_blocks": "172800", "token_id": "0"},
  notes=["commands.md 4.1: the QR texts, the file they are written to BEFORE anything is signed, what the node's answer does to that file.",
         "The claim keys are drawn at random on every run; commands.json has transactions of the C++ tool with their claim seeds."]),
T("voucher-claim", 64, "ClaimVoucher", "Claim a voucher from its QR text into an account; the voucher pays the fee.",
  [P("receiver", "address", "the account that receives")], [F("create_tx_id", "custom", computed="u64le: the id of the CreateVoucher, as the node lists it")],
  options=("create-tx-id", "chain"), custom="voucher_claim", vector={"file": "commands.json"}, example={"receiver": A_OTHER},
  key_param=P("voucher_qr", "voucher", "the voucher's QR text, ZBCV1:<8 hex>:<64 hex>: '-' reads standard input, '@env' or nothing reads ZBC_VOUCHER", env="ZBC_VOUCHER"),
  notes=["commands.md 4.2. The voucher's own key signs; the envelope's recipient is the receiver. It asks a node and does not run --offline.",
         "Its vectors are in commands.json."]),
T("voucher-extend", 65, "ExtendVoucher", "Pay a waiting voucher a longer life; anybody may.",
  [P("create_tx_id", "int64", "the id of the CreateVoucher that made the voucher"),
   P("claim_key", "hex32", "the voucher's PUBLIC claim key (64 hex), never its QR text"),
   P("extra_blocks", "uint32", "blocks to add (30 days is 172800)", min=1, max=2102400)],
  [F("create_tx_id", "u64le"), F("claim_key", "hex", size=32), F("extra_blocks", "u32le")],
  example={"create_tx_id": "-1234567890123456789", "claim_key": PUB2, "extra_blocks": "172800"}),

T("allowance-offer", 70, "OfferReplyAllowance", "Offer an account ZBC it may spend only on the fees of its replies to this offer.",
  [P("recipient", "address", "the account that may reply"), P("amount", "int64", "atomic ZBC held for the replies' fees; what is left comes back", min=1),
   P("replies", "uint32", "how many replies it pays at most", min=1, max=100),
   P("lifetime_blocks", "uint32", "blocks until what is left comes back (30 days is 172800)", min=2, max=172800)],
  [F("amount", "u64le"), F("replies", "u16le"), F("lifetime_blocks", "u32le")], recipient="required", options=("message", "encrypt", "chain"),
  example={"recipient": A_OTHER, "amount": "100000000", "replies": "3", "lifetime_blocks": "172800"}, vector={"message": "will you come?"}),
T("allowance-reply", 71, "AllowanceReply", "Reply to an allowance offer; the offer's allowance pays the fee.",
  [P("offer_tx_id", "int64", "the id of the OfferReplyAllowance")], [F("offer_tx_id", "u64le")], custom="allowance_reply", vector={"file": "commands.json"}, example={"offer_tx_id": "42"},
  notes=["commands.md 5. The node names the recipient (the offer's giver) and the fee; it does not run --offline.", "Its vectors are in commands.json."]),

T("place-stop-order", 278, "PlaceStopOrder", "Place an order that enters the book when a trade reaches its trigger price.",
  [P("market_id", "int64", "market id"), P("side", "uint8", "0 = bid (buy base), 1 = ask", min=0, max=1),
   P("price", "int64", "quote per base x 1e8", min=1), P("amount", "int64", "base amount, atomic", min=1),
   P("trigger_price", "int64", "quote per base x 1e8", min=1),
   P("trigger_direction", "uint8", "0 = fire when a trade is at or below the trigger, 1 = at or above", min=0, max=1),
   P("flags", "uint8", "bit0 market", required=False, default="0", min=0, max=1), P("expiry", "int64", "Unix seconds, 0 = good till cancelled", required=False, default="0")],
  [F("market_id", "u64le"), F("side", "u8"), F("price", "u64le"), F("amount", "u64le"), F("flags", "u8"), F("expiry", "u64le"),
   F("trigger_price", "u64le"), F("trigger_direction", "u8")],
  example={"market_id": "7", "side": "1", "price": "250000000", "amount": "100000000", "trigger_price": "240000000", "trigger_direction": "0", "flags": "0", "expiry": "1800000000"},
  notes=["commands.md 1: an expiry that is not 0 must be after the transaction's timestamp."]),

T("dfs-update-file", 264, "DFSUpdateFile", "Replace the content of an on-chain file of yours (the whole body at most 64 KB).",
  [P("path", "string", "absolute path of a file you created"), P("content_file", "file", "local file whose bytes become the new content")],
  [F("path", "str32"), F("content", "bytes32", "content_file", computed="the file's bytes")],
  example={"path": "/docs/hello.txt", "content_file": "<a file containing the 12 bytes 'hello zoobc\\n'>"}, notes=["commands.md 1: the path begins with /."]),
T("dfs-delete-file", 520, "DFSDeleteFile", "Delete an on-chain file of yours; each payer of its deposit gets its unused part back.",
  [P("path", "string", "absolute path of a file you created")], [F("path", "str32")], binary="zbc-dfs-delete-file", example={"path": "/docs/hello.txt"},
  notes=["commands.md 1: the path begins with /."]),
T("fund-stored-file", 296, "FundStoredFile", "Add to an active stored file's rent deposit; anyone may, and nothing added comes back.",
  [P("file_root", "hex32", "the stored file's root"), P("amount", "int64", "atomic ZBC to add", min=1000000)],
  [F("file_root", "hex", size=32), F("amount", "u64le")], binary="zbc-fund-stored-file", example={"file_root": H32, "amount": "1000000"}),

T("sender-list-mode", 3, "SetupAccountDataset", "Switch your sender list: accept only its senders, refuse its senders, or off.",
  [P("mode", "string", "accept, refuse or off")],
  [F("property", "custom", computed="str32 'senders:mode'"), F("value", "custom", computed="str32 the mode; empty for off")],
  options=(), custom="sender_list", example={"mode": "accept"},
  notes=["commands.md 10. The mode off is type 259 (RemoveAccountDataset)."]),
T("sender-list-add", 3, "SetupAccountDataset", "Add a sender to your accept or refuse list: its hash, never the address.",
  [P("list", "string", "accept or refuse"), P("sender", "string", "the sender's address, any format the chain holds")],
  [F("property", "custom", computed="str32 'senders:<list>:<entry, 64 lower-case hex>'"), F("value", "custom", computed="str32 empty")],
  options=("holder", "chain"), custom="sender_list", example={"list": "refuse", "sender": A_OTHER}, notes=["commands.md 10."]),
T("sender-list-remove", 259, "RemoveAccountDataset", "Remove a sender from your accept or refuse list.",
  [P("list", "string", "accept or refuse"), P("sender", "string", "the sender's address, or its 64-hex entry")],
  [F("property", "custom", computed="str32 'senders:<list>:<entry, 64 lower-case hex>'"), F("value", "custom", computed="str32 empty")],
  options=("holder", "chain"), custom="sender_list", example={"list": "refuse", "sender": A_OTHER}, notes=["commands.md 10."]),
T("block-set", 66, "SetBlockLines", "Write lines of your one blocking list, up to 32 in one transaction.",
  [P("lines", "string", "\"block|allow <kind|everything> <everybody|me|address>\", comma separated")],
  [F("lines", "custom", computed="u8 count ‖ per line: u8 op (1 block, 2 allow) ‖ u8 kind (0 to 11) ‖ u8 who (0 everybody, 1 me, 2 an account) ‖ for an account its 32-byte entry")],
  options=("holder", "chain"), custom="block_lines", example={"lines": "block games everybody,allow games " + A_OTHER + ",block funds me"},
  notes=["commands.md 11. Without a fee given, the default fee is paid once per line."]),
T("block-remove", 66, "SetBlockLines", "Remove lines of your blocking list.",
  [P("lines", "string", "\"<kind|everything> <everybody|me|address|64-hex entry>\", comma separated")],
  [F("lines", "custom", computed="as block-set, with op 0 (remove)")],
  options=("holder", "chain"), custom="block_lines", example={"lines": "games everybody,games " + A_OTHER + ",funds " + H32}, notes=["commands.md 11."]),
T("set-transact-policy", 50, "SetTransactPolicy", "Refuse whole categories of transactions, sent or received.",
  [P("categories", "string", "comma list of categories to REFUSE: payments,apps,tokens,exchange,data,escrow,node,bridge,governance, or 'none' to allow all")],
  [F("mask", "custom", computed="u16le: bit 0 payments, 1 apps, 2 tokens, 3 exchange, 4 data, 5 escrow, 6 node, 7 bridge, 8 governance")],
  custom="transact_policy", example={"categories": "apps,exchange"},
  notes=["commands.md 1: 'none' and '0' add nothing; another word is a usage error."]),

T("decline-escrow-request", 516, "DeclineEscrowRequest", "Decline an escrow request (as the payer) or a pending escrow (as the recipient).",
  [P("target_id", "int64", "the EscrowRequest's id, or the escrowed transaction's id"), P("reason", "string", "why (UTF-8, at most 512 bytes)", required=False, default=""),
   P("target", "string", "'request' (you are the payer) or 'escrow' (you are the recipient)", required=False, default="request"),
   P("counterparty", "string", "who is told; left out: read from the node; '-' leaves it empty", required=False, default="")],
  [F("target_id", "u64le"), F("reason", "str16"), F("target", "custom", computed="nothing for a request; one byte 01 for an escrow")],
  options=("message", "encrypt", "chain"), custom="decline", example={"target_id": "42", "reason": "not mine", "target": "escrow", "counterparty": A_OTHER},
  notes=["commands.md 6.1. The envelope's recipient is the other side: the counterparty given, or read from the node."]),
T("fund-escrow-request", 1, "SendZBC", "Fund an escrow request that names you as the payer: a SendZBC escrowed on the request's terms.",
  [P("request_id", "int64", "the EscrowRequest's id")], [F("amount", "custom", computed="u64le: the request's proposed_amount")],
  options=("message", "encrypt", "request"), custom="fund_escrow_request", vector={"file": "commands.json"}, example={"request_id": "42"},
  notes=["commands.md 6.2. The recipient is the requester; the envelope's escrow block names the request (signing.md 3).", "Its vectors are in commands.json."]),
T("escrow-approve-when", 68, "ApproveEscrowWhen", "Approver: let the chain approve an escrow when a fact is proved.",
  [P("escrow_hash", "hex32", "the escrowed transaction's hash"), P("until_height", "uint32", "the last block the trigger waits in"),
   P("fact", "string", "height | event | app | payment | escrow"),
   P("a", "string", "height: the block; event: its id; app: its id; payment: the coin (0 = ZBC, else a token id); escrow: the other escrowed transaction's hash"),
   P("b", "string", "event: the value; app: the winner (empty = a draw); payment: the least amount, atomic", required=False, default=""),
   P("c", "string", "payment: the payer", required=False, default=""), P("d", "string", "payment: the payee", required=False, default="")],
  [F("escrow_hash", "hex", size=32), F("until_height", "u32le"), F("fact", "custom", computed="u8 1 to 5, then the fact's fields: commands.md 7")],
  options=("message", "encrypt", "chain"), custom="escrow_fact",
  example={"escrow_hash": H32, "until_height": "200000", "fact": "payment", "a": "0", "b": "100000000", "c": A_OTHER, "d": A_SELF}, notes=["commands.md 7."]),
T("declare-source", 69, "DeclareSource", "Declare an outside source: the registry nodes fetch an https URL at each round and attest what a JSON pointer finds there.",
  [P("url", "string", "https://<host name>/<path> (no IP address, no port)"), P("pointer", "string", "RFC 6901 JSON pointer, e.g. /price ('' = the whole document)"),
   P("first_height", "uint32", "the first round's block"), P("interval", "uint32", "blocks between rounds (0 for one round, else at least 4)"),
   P("rounds", "uint32", "1 to 1000"), P("form", "string", "number | text"), P("decimals", "uint8", "a number: rounded to 0 to 18 decimals", required=False, default="0")],
  [F("url", "str16"), F("pointer", "str8"), F("first_height", "u32le"), F("interval", "u32le"), F("rounds", "u16le"),
   F("form", "custom", computed="u8: 0 number, 1 text"), F("decimals", "u8")],
  custom="outside_source",
  example={"url": "https://prices.example.org/zbc", "pointer": "/price", "first_height": "200000", "interval": "240", "rounds": "30", "form": "number", "decimals": "8"},
  notes=["commands.md 8: what a URL, a pointer and the rounds must be."]),

T("link-account", 55, "LinkAccount", "Link another address into your account group; it consents with its key.",
  [P("member_privkey", "privkey", "private key (64 hex) of the ZBC address that joins; it signs its consent"),
   P("valid_until_height", "uint32", "the consent expires after this block height"),
   P("link_seq", "uint32", "the group's current link_seq (0 for a new group)", required=False, default="0")],
  [F("version", "literal", value="01"), F("member", "custom", computed="u8 36 ‖ the member's account: 00000000 ‖ its public key"),
   F("valid_until_height", "u32le"), F("link_seq", "u32le"), F("consent", "custom", computed="u8 0 ‖ u16le 64 ‖ the member's Ed25519 signature: commands.md 9")],
  custom="group_consent", example={"member_privkey": SEED1, "valid_until_height": "200000", "link_seq": "0"}, notes=["commands.md 9."]),
T("transfer-group-control", 58, "TransferGroupControl", "Hand control of your group to another member; it consents with its key.",
  [P("new_controller_privkey", "privkey", "private key (64 hex) of the member taking control; it signs its consent"),
   P("valid_until_height", "uint32", "the consent expires after this block height"),
   P("link_seq", "uint32", "the group's current link_seq", required=False, default="0")],
  [F("version", "literal", value="01"), F("new_controller", "custom", computed="u8 36 ‖ the new controller's account: 00000000 ‖ its public key"),
   F("valid_until_height", "u32le"), F("link_seq", "u32le"), F("consent", "custom", computed="u8 0 ‖ u16le 64 ‖ the new controller's Ed25519 signature: commands.md 9")],
  custom="group_consent", example={"new_controller_privkey": SEED1, "valid_until_height": "200000", "link_seq": "3"}, notes=["commands.md 9."]),

T("queue-attendance", 59, "QueueAttendance", "A queued node proves that it is online in this window.",
  [P("block_height", "uint32", "height of a block at most 120 blocks old"), P("block_hash", "hex32", "that block's hash")],
  [F("block_height", "u32le"), F("block_hash", "hex", size=32)], sender_key="node_privkey",
  example={"block_height": "1000", "block_hash": "5a" * 32}, vector={"key": "ed25519:" + SEED2},
  notes=["Typed node keys only: the node's own account sends it (../node-keys.md 5), without an escrow.",
         "It is the one command a node's own account may pay for: the default fee applies and a fee given is sent (a queued node pays from its stake)."]),
]

# ---- commands that send nothing ------------------------------------------------------------------
def H(command, description, params, options=(), section=""):
    return {"command": command, "description": description, "params": params, "options": list(options), "section": section}
HELPERS = [
H("registration-proof", "Make a gateway's or relay's key proof for a registration another account sends (no transaction)",
  [P("kind", "string", "gateway or relay"), P("owner", "address", "the account that sends the registration"),
   P("domain", "string", "the domain the registration names"), P("url", "string", "the url the registration names"),
   P("gateway_key", "string", "for a relay: the gateway it serves (ZBG_ address or 64 hex); empty for a gateway", required=False, default=""),
   P("registered_privkey", "privkey", "the gateway's (or relay's) private key: ZBC_REGISTERED_KEY, or '-' for standard input", required=False, default="", env="ZBC_REGISTERED_KEY")],
  section="commands.md 12.1"),
H("sender-list-entry", "The entry (hash) and the two row names of a sender on a holder's list, computed here",
  [P("holder", "string", "the list's account"), P("sender", "string", "the sender's account")], ("chain",), "commands.md 12.2"),
H("block-entry", "The entry (hash) of a sender on a holder's lines, computed here",
  [P("holder", "string", "the lines' account"), P("sender", "string", "the sender's account")], ("chain",), "commands.md 12.2"),
H("sender-list-check", "Would the next block accept a payment from this sender to this account? (its sender list)",
  [P("recipient", "string", "the account paid"), P("sender", "string", "the account that would send")], ("chain",), "commands.md 12.3"),
H("block-check", "Would the next block let this sender's transaction reach this account? (its lines)",
  [P("recipient", "string", "the account it reaches"), P("sender", "string", "the account that would send"),
   P("type", "string", "the transaction type number", required=False, default="1")], ("chain",), "commands.md 12.3"),
H("sender-list-show", "Show an account's sender list (mode, counts, entries)",
  [P("account", "string", "the list's account")], ("chain", "test"), "commands.md 12.4"),
H("block-show", "Show an account's blocking lines", [P("account", "string", "the lines' account")], ("chain", "test"), "commands.md 12.4"),
H("storage-duty", "Show a registry node's counted missed storage rounds and their charges",
  [P("node", "string", "node id, ZNK_ name or key hash, 64 hex (default: the node the API runs on)", required=False, default="")], ("node",), "commands.md 12.5"),
H("cancel-pending", "Ask the node to drop YOUR pending transaction (signed; local to that node)",
  [dict(KEY), P("transaction_hash", "string", "hash of your pending transaction (64 hex)")], (), "commands.md 12.6"),
H("verify-wallet-notice", "Check the chain's wallet.release notice in a node's answer: set and signed by the wallet publisher (no node asked)",
  [P("publisher", "string", "the chain's pinned wallet publisher (ZBC_, or 72 / 64 hex): never an account a node names"),
   P("answer_file", "string", "a file holding the node's answer to GET /api/v1/accounts/<publisher>/datasets/own/wallet.release")], (), "commands.md 12.7"),
]

ENCODINGS = {
    "u8": "1 byte", "u16le": "2 bytes little-endian", "u32le": "4 bytes little-endian",
    "u64le": "8 bytes little-endian; an int64 is written as its two's-complement uint64",
    "hex": "raw bytes given as hex (fixed `size` when stated)",
    "hex16": "u16le byte length, then the bytes", "bytes32": "u32le byte length, then the bytes",
    "str8": "u8 byte length, then the UTF-8 bytes", "str16": "u16le byte length, then the UTF-8 bytes", "str32": "u32le byte length, then the UTF-8 bytes",
    "address": "the typed account address bytes (addresses.md section 1; 36 bytes for a ZooBC account)",
    "address_list": "the typed address bytes of each entry, concatenated",
    "address_list8": "u8 count, then the typed address bytes of each entry",
    "address8": "u8 byte length, then the typed address bytes (37 bytes in all for a ZooBC account)",
    "address32": "u32le byte length, then the typed address bytes (40 bytes in all for a ZooBC account, 28 for an Ethereum one)",
    "split_list8": "u8 count, then per entry: u8 address byte-length, the typed address bytes, u16le share in basis points. Written as ADDRESS=PERCENT, comma separated; PERCENT takes at most two decimals and is multiplied by 100 with integer arithmetic (70 -> 7000, 29.5 -> 2950)",
    "sender_address": "the signing account's 36-byte typed address (00000000 ‖ public key)",
    "pubkey_of_key": "the 32-byte Ed25519 public key derived from the named private-key parameter",
    "key32": "32 bytes from a `key` parameter: 64 hex, or a ZNK_/ZBG_/ZBR_ text address decoded (addresses.md)",
    "literal": "the fixed bytes in `value` (hex)",
    "custom": "cannot be produced by the generic serialiser; see `computed`",
}
KINDS = {
    "privkey": "64 hex characters, a 32-byte Ed25519 seed; with `list`, a comma-separated list of them (at least one). Secret: never printed",
    "address": "any address form of addresses.md section 3",
    "address_list": "comma-separated addresses; may be empty",
    "split_list": "comma-separated ADDRESS=PERCENT entries (max 10); PERCENT takes at most two decimals; 'clear', 'none' or empty removes the policy",
    "key": "64 hex characters (optionally 0x-prefixed) or a ZNK_/ZBG_/ZBR_ text address; an account's address (ZBC_) is no machine's key and is refused",
    "int64": "decimal; negative only for an id, the one whole number without `min`", "uint64": "decimal", "uint32": "decimal", "uint8": "decimal 0-255",
    "hex32": "exactly 64 hex characters", "hexbytes": "hex of any even length, may be empty",
    "voucher": "a voucher's QR text, ZBCV1:<8 hex>:<64 hex>, any letter case; it holds a private key. Secret: never printed",
    "string": "UTF-8 text", "file": "path of a local file whose bytes are used",
}

# No number is negative (cli-contract.md 1): the reference refuses a leading minus for every whole number but an id, which is the first
# 8 bytes of a hash read as a signed integer (a token, an app, a market, an order, an offer, a schedule, a trigger, a transaction).
# So every whole-number parameter gets "min": 0 unless its row states a minimum, and an id none.
IDS = {"app_id", "base_token", "create_tx_id", "give_token", "market_id", "offer_id", "offer_tx_id", "order_id", "quote_token", "request_id", "schedule_id",
       "stake_token", "target_id", "target_tx_id", "token_id", "transaction_id", "trigger_id", "want_token"}
def never_negative(p):
    if p["kind"] not in ("int64", "uint64", "uint32", "uint8") or "min" in p: return p
    if p["name"] in IDS:
        assert p["kind"] == "int64", p["name"]
        return p
    out = {}
    for k, v in p.items():   # where P() puts it: before max and list
        if k in ("max", "list") and "min" not in out: out["min"] = 0
        out[k] = v
    out.setdefault("min", 0)
    return out

def main():
    OUT.mkdir(parents=True, exist_ok=True)
    seen = set()
    for t in TX:
        assert t["command"] not in seen, t["command"]; seen.add(t["command"])
        t["params"] = [never_negative(p) for p in t["params"]]
        for p in t["params"]:   # a private key is always kind privkey, so no tool prints it (cli-contract.md 4)
            assert (p["kind"] == "privkey") == (p["name"].endswith("privkey") or p["name"].endswith("privkeys")), (t["command"], p["name"])
            assert not p.get("list") or p["kind"] == "privkey", (t["command"], p["name"])
        (OUT / (t["command"] + ".json")).write_text(json.dumps(t, indent=2, ensure_ascii=False) + "\n")
    index = {
        "license": LICENSE,
        "description": "Index of spec/transactions: one file per transaction type. Field meanings in README.md.",
        "encodings": ENCODINGS, "param_kinds": KINDS,
        "transactions": [{"command": t["command"], "type": t["type"], "name": t["name"], "binary": t["binary"],
                          "recipient": t["recipient"], "needs_node": t["needs_node"], "custom": t["custom"]} for t in TX],
    }
    (OUT / "index.json").write_text(json.dumps(index, indent=2, ensure_ascii=False) + "\n")
    for h in HELPERS:
        h["params"] = [never_negative(p) for p in h["params"]]
        for p in h["params"]: assert (p["kind"] == "privkey") == p["name"].endswith("privkey"), (h["command"], p["name"])
    (OUT.parent / "helpers.json").write_text(json.dumps({
        "license": LICENSE,
        "description": "The commands that send no transaction, besides sign-message, verify-message and decrypt-message (cli-contract.md 4). "
                       "Parameters and options as in transactions/README.md; `section`: what each does.",
        "helpers": HELPERS}, indent=2, ensure_ascii=False) + "\n")
    print("wrote %d transaction files + index.json to %s" % (len(TX), OUT))

if __name__ == "__main__":
    main()
