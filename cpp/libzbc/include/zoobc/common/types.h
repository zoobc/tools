// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#ifndef ZOOBC_COMMON_TYPES_H
#define ZOOBC_COMMON_TYPES_H

#include <cstdint>
#include <string>
#include <vector>

namespace zoobc {

// Note: ChainTypeID is defined in chain_type.h
// Use ChainTypeID::MainChain and ChainTypeID::SpineChain

// Transaction types (IDs match Go implementation in model/transaction.pb.go)
// Pattern: Base transaction types use sequential IDs (0-7)
// Node registration variants use: 2 + (subtype * 256) pattern
// Account dataset variants use: 3 + (subtype * 256) pattern
// Liquid payment variants use: 6 + (subtype * 256) pattern
// Fee vote variants use: 7 + (subtype * 256) pattern
enum class TransactionType : uint32_t {
    Empty                     = 0,      // EmptyTransaction
    SendZBC                   = 1,      // SendZBCTransaction
    NodeRegistration          = 2,      // NodeRegistrationTransaction - Register new node
    SetupAccountDataset       = 3,      // SetupAccountDatasetTransaction
    ApprovalEscrow            = 4,      // ApprovalEscrowTransaction
    MultiSignature            = 5,      // MultiSignatureTransaction
    LiquidPayment             = 6,      // LiquidPaymentTransaction
    FeeVoteCommitment         = 7,      // FeeVoteCommitmentVoteTransaction
    AddPrepaidStorage         = 9,      // AddPrepaidStorageTransaction - fund dataset storage rent
    // ----- Native tokens / colored coins (Epsilon) -----
    IssueToken                = 10,     // IssueTokenTransaction  - create a token, lock backing
    TransferToken             = 11,     // TransferTokenTransaction
    MintToken                 = 12,     // MintTokenTransaction    - add backing, mint to self (if mintable)
    BurnToken                 = 13,     // BurnTokenTransaction    - burn/redeem (reclaim backing if redeemable)
    FinanceToken              = 14,     // FinanceTokenTransaction - top up survival financing
    // ----- Event triggers Phase B (on-chain, deterministic) — EVENT_TRIGGERS.md -----
    CreateTrigger             = 15,     // CreateTriggerTransaction - schedule a SendZBC at a future block height
    CancelTrigger             = 16,     // CancelTriggerTransaction - cancel a pending trigger, refund the owner
    AttestEvent               = 17,     // AttestEventTransaction (Phase C oracle) - an authorized node attests an external (event_id,value)
    // ----- Exchange: atomic swap-offer primitive (docs/EXCHANGE_DESIGN.md) -----
    CreateSwapOffer           = 18,     // maker offers give_amount of give_token for want_amount of want_token (give held)
    AcceptSwapOffer           = 19,     // taker fills an open offer: atomic swap give<->want + fees
    CancelSwapOffer           = 20,     // maker cancels an open offer, refund the held give_amount
    // ----- Exchange: order-book CLOB (docs/EXCHANGE_DESIGN.md) -----
    CreateMarket              = 21,     // open a permissionless (base,quote) market, paying a rent deposit
    PlaceOrder                = 22,     // place a limit/market buy/sell order; matches the resting book, rests the remainder
    CancelOrder               = 23,     // cancel a resting order, refund the held remainder
    // ----- On-chain apps (docs/APPS_DESIGN.md) -----
    CreateApp                = 24,     // open an app: type + stake (token,amount) + seats + params + [opponent]
    JoinApp                  = 25,     // join an open app seat, locking an equal stake
    AppMove                  = 26,     // one move (app_id + move_bytes); rules enforced on-chain
    ResignApp                = 27,     // forfeit; your stake share goes to the opponent(s)
    ClaimAppTimeout          = 28,     // claim the win if an opponent abandoned past the per-move deadline
    ScheduledTransfer         = 29,     // recurring/vested transfer (scheduler)
    CancelSchedule            = 30,     // revoke (sender) or decline (recipient) a schedule
    ReassignSchedule          = 31,     // recipient redirects future fires
    // ----- On-chain release governance (docs/ …onchain-release-and-gateway-registry.md) -----
    RegisterRelease           = 32,     // publish a signed binary release (version + manifest hash), by the release authority
    ReleaseAuthorityPropose   = 33,     // current authority proposes a hand-off to a pending address
    ReleaseAuthorityAccept    = 34,     // pending address accepts, becoming the new release authority
    RevokeRelease             = 35,     // authority revokes a previously-published release (e.g. bad build)
    // ----- On-chain gateway registry (Track B) -----
    RegisterGateway           = 36,     // register a gateway: gateway_key + domain + url, locking a stake
    GatewayHeartbeat          = 37,     // liveness proof: an unforgeable, tip-fresh reference-block-hash beat
    UnregisterGateway         = 38,     // owner withdraws its gateway, refunding the locked stake
    // ----- App state channels (2-player only): off-chain signed moves, one on-chain settlement -----
    SettleApp                = 39,     // settle a channel app on-chain: replay the ordered signed moves through the rules, pay the winner

    StoreFile                 = 40,     // anchor a decentralized-storage file: manifest (root + piece ids) + a rent deposit; content lives off-chain (sharded)
    SubmitStorageProof        = 41,     // a holder attests possession of a challenged piece this epoch: H(piece_bytes ‖ chain-nonce); tallied for rent reward / slash
    TransferDataset           = 42,     // propose transfer of a dataset object's ownership (two-step; pending until AcceptDataset)
    SetDatasetPolicy          = 43,     // set a dataset object's manage policy (owner-only/whitelist/blacklist/open) + acl edits
    AcceptDataset             = 44,     // proposed owner accepts a pending TransferDataset — becomes owner + billing fallback
    DeleteDataset             = 45,     // owner deletes a whole dataset object: deactivate all entries + refund remaining ZBS_ deposit
    RegisterArchival          = 46,     // announce a registered node as archival (serves history + the read API): node_key + domain + url
    UnregisterArchival        = 47,     // withdraw an archival announcement (owner only)
    RegisterRelay             = 48,     // announce a relay a gateway runs (voice/video/data passthrough): relay_key + gateway_key + domain + url
    UnregisterRelay           = 49,     // withdraw a relay announcement (owner only)
    SetTransactPolicy         = 50,     // set the sender's per-account umbrella opt-out bitmask (bidirectional refusal)
    SetConsensusParam         = 51,     // a registry node votes to change an ECONOMIC consensus parameter; at the cycle end the value becomes the average of the counted registry nodes' votes, silent ones at today's value, each limited to its step (param_governance.h CountAverage)
    // ---- Paid longevity: keep a transaction's payload retrievable past the prune horizon --------
    // Nodes prune transactions below snapshot N-1. That is correct behaviour and stays — the answer
    // for data someone wants kept is to PAY for it, not to switch pruning off. FundLongevity
    // attaches a deposit to a target transaction id; rent is drawn from that deposit each period and
    // the transaction (and its block header) is excluded from pruning while the deposit lasts.
    // Anyone may sponsor anything; the sponsor may cancel, forfeiting the remainder (owner's rule).
    FundLongevity             = 52,     // body: target_tx_id(8 LE) | amount(8 LE) | target_height(4 LE) | target_bytes(8 LE) (last two from longevity_stated_target)
    CancelLongevity           = 53,     // body: target_tx_id(8 LE) — sponsor only; refunds the remainder less the period being consumed (owner rule 2026-08-31). RETIRED from `survival_field`: top-ups cannot be taken back (refused at admission, a fee-floor no-op if mined)
    // The OWNER of a transaction (its sender's account, group-aware, recorded on the longevity record)
    // ends that transaction's longevity record now: the remaining deposit goes to the longevity node
    // pool, never to the owner or a funder, and the transaction rejoins ordinary pruning. Gated by the
    // `survival_field` activation height. Body: target_tx_id(8 LE). [53,1,0,0]
    CloseLongevity            = 309,
    // Anyone adds to an ACTIVE stored file's rent deposit (wallet prompt 12, gap 3): the file lives
    // longer; nothing added can be taken back, and what is left when it runs out goes to the longevity
    // node pool (rule survival_field). Gated by `stored_file_topup`. Body: file_root(32) | amount(i64 LE).
    // [40,1,0,0]
    FundStoredFile            = 296,
    // Split policy (docs/SPLIT_POLICY.md, owner decisions 2026-09-20): the sender's own account forwards
    // every INCOMING credit to up to 10 recipients by basis-point shares; what the shares do not cover
    // (an unassigned remainder, or an amount too small to divide) stays in the account. Body:
    // count(u8) | count x [addr_len(u8) | address | share_bp(u16 LE)]; count 0 clears. Consensus.
    SetSplitPolicy            = 54,
    // Account groups (docs/ACCOUNT_GROUPS.md, owner decisions 2026-09-23): ONE account reachable at
    // up to `account_group_max_members` addresses of any signing type. The pooled balance and
    // everything the group owns live on a keyless group address; one member, the controller,
    // manages it. Gated by the `account_groups` activation height. Body layouts in the doc.
    LinkAccount               = 55,     // controller + joining address both consent; the joiner's assets move into the group
    UnlinkAccount             = 56,     // the controller removes a member, or a member leaves; it takes nothing
    SetMemberPermissions      = 57,     // controller sets a member's spend flag and per-period ZBC limit
    TransferGroupControl      = 58,     // controller hands the role to a member; both sign
    EquivocationReport        = 60,     // 11 F6 (c): two signed headers by one producer over one parent; fee-free duty, charges the producer a miss (rule equivocation_miss)
    // The pre-genesis roll call (owner decision 2026-10-27, j51; consensus/roll_call.h): a GENESIS seat's node answers
    // that it runs this chain's genesis. Fee-free duty signed by the node key, empty body; valid only in blocks
    // 1 .. roll_call_blocks, once per seat. A seat that has not answered is not drawn from block 3 (an answer in block k counts
    // from the draw of block k + 2) and leaves the registry at the window's last block (never below three seats).
    RollCall                  = 61,
    // A registered node that voted both ways on one spine block candidate (owner decision 2026-11-04, A7): its spine
    // signature on the candidate's signed header bytes and its non-signing statement on the same candidate. Fee-free
    // duty from a registered node's key; charges the voter one miss once per (node, spine height) (rule
    // spine_equivocation_report). Signing two different candidates at one height is NOT reportable: a node freed by
    // non-signing statements may sign a new candidate.
    SpineEquivocationReport   = 62,
    // The claimable voucher (owner decision D135, rule claimable_voucher; transaction/voucher.h). CreateVoucher holds ZBC
    // under claim keys the creator's wallet makes; ClaimVoucher, signed by one of those keys, pays it to the account the
    // envelope names. Bodies, little-endian:
    //   CreateVoucher: lifetime_blocks(u32) | count(u16, 1..VOUCHER_MAX_PER_TX) | count x [claim_key(32) | amount(i64)]
    //   ClaimVoucher:  create_tx_id(i64), the id of the CreateVoucher that made the voucher of the signing key
    // Rule voucher_holds_tokens (bundle 607): CreateVoucher's token form names a genesis coin or a user token once,
    //   lifetime_blocks(u32) | count(u16) | token_id(i64) | count x [claim_key(32) | units(i64)]
    // Rule voucher_life_extended (bundle 607): ExtendVoucher, from any account, pays a waiting voucher more blocks,
    //   ExtendVoucher: create_tx_id(i64) | claim_key(32) | extra_blocks(u32)
    CreateVoucher             = 63,
    ClaimVoucher              = 64,
    ExtendVoucher             = 65,
    // The one blocking model (owner decisions D204, D206-D209; rule block_lines, bundle 700; transaction/block_lines.h,
    // docs/BLOCKING.md): the sender writes or removes up to 32 lines of its own list "block or allow, a kind or everything,
    // from everybody, me or an account". Body: count(u8, 1..32) | count x [op(u8) | kind(u8) | who(u8) | entry(32, who 2)].
    // It replaces SetTransactPolicy (50) and the sender lists from the rule's height. Never itself judged.
    SetBlockLines             = 66,
    // Rule escrow_approved_by_fact (bundle 700, D137): ApproveEscrowWhen, from an escrow's approver: approve it when a fact the
    //   chain proves is seen (a height, an event decided with a value, an app decided, a payment, another escrow approved);
    //   body in transaction/escrow_trigger.h.
    ApproveEscrowWhen         = 68,
    // Rule outside_sources (bundle 700, D151): DeclareSource, an outside source the registry nodes fetch at its rounds and
    //   attest (AttestEvent ZBSRC1:<source id>:<round height>); body in transaction/outside_source.h.
    DeclareSource             = 69,
    // The response allowance (owner decisions D125, D202, rule reply_allowance; transaction/reply_allowance.h). An offer
    // holds ZBC that its recipient may spend only on the fees of its replies to the offer; a reply names the offer and
    // its fee comes out of what is left, so an account that holds nothing can answer. Bodies, little-endian:
    //   OfferReplyAllowance: amount(i64, > 0) | replies(u16, 1..ALLOWANCE_MAX_REPLIES) | lifetime_blocks(u32,
    //                        2..ALLOWANCE_MAX_LIFETIME_BLOCKS), exactly 14 bytes; the recipient (another account) may reply
    //   AllowanceReply:      offer_tx_id(i64), exactly 8 bytes; the recipient is the offer's sender; the message answers
    OfferReplyAllowance       = 70,
    AllowanceReply            = 71,
    QueueAttendance           = 59,     // a QUEUED node proves it is online: body = block_height(4 LE) | block_hash(32) of a block at most 120 blocks old; signed by the node key; fee drained from the node's stake (owner decision 2026-10-19, rule queue_attendance)
    NodeRegistrationUpdate    = 258,    // UpdateNodeRegistrationTransaction [2,1,0,0]
    RemoveAccountDataset      = 259,    // RemoveAccountDatasetTransaction [3,1,0,0]
    LiquidPaymentStop         = 262,    // LiquidPaymentStopTransaction [6,1,0,0]
    FeeVoteReveal             = 263,    // FeeVoteRevealVoteTransaction [7,1,0,0]
    EscrowRequest             = 260,    // EscrowRequestTransaction [4,1,0,0] - Recipient-initiated escrow
    // A stop order (rule exchange_stop_orders): an order that sleeps until the market's trades reach its trigger price and
    // is then placed by the network itself. Body (43 bytes exactly, little-endian): the 34 bytes of a PlaceOrder, then
    // trigger_price(i64, > 0) | trigger_direction(u8: 0 = fire on a fill at or below the trigger, 1 = at or above).
    PlaceStopOrder            = 278,    // [22,1,0,0]
    // The payer an EscrowRequest names declines it, with a reason (owner decision 2026-09-23). Gated by
    // the `escrow_request` activation height. Body: request_id(8 LE) | reason_len(u16 LE) | reason
    // (UTF-8, at most ESCROW_REQUEST_DECLINE_REASON_MAX bytes, no NUL). docs/escrow-message-spec.md.
    DeclineEscrowRequest      = 516,    // [4,2,0,0]
    RemoveNodeRegistration    = 514,    // RemoveNodeRegistrationTransaction [2,2,0,0]
    ClaimNodeRegistration     = 770,    // ClaimNodeRegistrationTransaction [2,3,0,0]

    // DFS (Distributed File System) transaction types
    // Pattern: 8 + (subtype * 256)
    DFSCreateFile             = 8,      // DFSCreateFileTransaction - Create a new file
    DFSUpdateFile             = 264,    // DFSUpdateFileTransaction [8,1,0,0] - Update existing file
    DFSDeleteFile             = 520,    // DFSDeleteFileTransaction [8,2,0,0] - Delete a file

    // ----- Same-kind batches (owner decisions TX2/TX3, 2026-10-24; transaction/batch_rules.h) -----
    // One transaction carries several actions of ONE kind, all or nothing: every action is checked
    // before any applies. Its minimum fee is the sum of the minimum fees the actions would pay as
    // separate one-action transactions. The envelope recipient is empty: the recipients are in the
    // body. All integers little endian; `addr` is a typed address (01 §4.1), 24 bytes or more.
    //   count(u16) is 1 .. the type's maximum (batch_rules.h: kMaxPayments, kMaxTokenTransfers,
    //   kMaxStorageProofs), and the body ends exactly after the last action.
    // SendZBCBatch: several ZBC payments from the sender.
    //   Body: count(u16) | count x [ addr_len(u8) | addr | amount(i64, > 0) ]
    SendZBCBatch              = 257,    // [1,1,0,0]
    // TransferTokenBatch: several token transfers from the sender (any tokens), the fee in ZBC.
    //   Body: count(u16) | count x [ token_id(i64, != 0) | addr_len(u8) | addr | amount(i64, > 0) ]
    TransferTokenBatch        = 267,    // [11,1,0,0]
    // SubmitStorageProofBatch: a node's possession proofs for one storage epoch, one batch per node
    // per epoch; a fee-free duty like SubmitStorageProof (fee exactly 0 under rule duty_fee_free).
    //   Body: epoch(u64) | count(u16) | count x [ piece_id(32) | proof(32) ], piece ids distinct
    SubmitStorageProofBatch   = 297     // [41,1,0,0]

    // NOTE: Coinbase rewards are NOT transaction types (matching Go implementation)
    // Coinbase is calculated per block and stored in block.total_coinbase field
};

// Node-signed, FEE-EXEMPT transaction types. A node votes/attests from its own key
// (address type 17: 11000000 + the key hash), and that account holds no balance — the owner's funds live in the
// wallet and never touch the node. So these types pay no fee and must skip the balance gate.
//
// Skipping the balance gate is safe ONLY because the authoritative "is the sender really a
// registered node?" check runs in TransactionExecutor::CanApplyUnconfirmed, which has the registry.
// A non-node is rejected there, so this cannot become a free-transaction flood.
// Node-signed transaction types: the node submits these itself, from its OWN account
// (00000000 ‖ node_public_key — a perfectly ordinary ZBC address), not from the owner's wallet.
//
// These used to be FEE-EXEMPT, on the assumption that the node's account holds no balance. Owner
// decision 2026-08-09 reverses that: the node's account is funded (genesis seeds it, and the owner
// can top it up like any address), and a node pays for the block space it consumes exactly like
// everybody else. The exemption was a free-transaction channel — worse, the declared fee was still
// minted into the reward pool — and "a node is trusted" is not a reason to let it write unpriced
// rows into everyone's permanent storage.
//
// The predicate is kept because these types ARE still special in one way: their sender is the node
// account rather than a wallet, so an unfunded node stops attesting rather than failing loudly in
// someone's UI. Callers use it to log that clearly.
// Duty transactions (4 F1 follow-up, the duty lane): a node's proof of life or of possession, fee-free
// and bounded by their own window rules. The pool admits them when full, never evicts them for fee
// pressure, and block assembly takes them first (capped), so a flood of floor-fee transactions
// cannot starve a node's attestation, a queued node's attendance or a storage proof.
// The node-signed duties that declare a fee of exactly zero under rule duty_fee_free (18 F1, D14).
inline bool IsFeeFreeDutyType(TransactionType t) {
    return t == TransactionType::SubmitStorageProof || t == TransactionType::SubmitStorageProofBatch ||
           t == TransactionType::AttestEvent ||
           t == TransactionType::SetConsensusParam || t == TransactionType::FeeVoteCommitment ||
           t == TransactionType::FeeVoteReveal || t == TransactionType::EquivocationReport ||
           t == TransactionType::RollCall || t == TransactionType::SpineEquivocationReport;
}
// The duty lane (TransactionPool): one pending per duty object per node, one per node per block,
// admitted over capacity, never evicted. The liveness attestation and the five fee-free duties.
inline bool IsDutyType(TransactionType t) {
    return t == TransactionType::QueueAttendance || IsFeeFreeDutyType(t);
}

inline bool IsNodeSignedType(TransactionType t) {
    return t == TransactionType::SubmitStorageProof || t == TransactionType::SubmitStorageProofBatch ||
           t == TransactionType::SetConsensusParam ||
           t == TransactionType::QueueAttendance || t == TransactionType::EquivocationReport ||
           t == TransactionType::RollCall || t == TransactionType::SpineEquivocationReport;
}

// Umbrella categories for the per-account transact policy (SetTransactPolicy). FIXED SET — baked in
// before mainnet (can't change once live). Each account carries a 9-bit opt-out mask; a transaction is
// REFUSED if the sender OR the recipient has opted out of its category (bidirectional: opting out of a
// category removes both sending AND receiving it). Bit index = the enum value.
enum class TxCategory : uint8_t {
    Payments = 0,       // SendZBC, liquid/scheduled/trigger transfers
    Apps = 1,          // create/join/move/resign/timeout/settle
    Tokens = 2,         // issue/transfer/mint/burn/finance colored coins
    Exchange = 3,       // swap offers + order-book markets
    DataStorage = 4,    // datasets, prepaid storage, files (DFS/StoreFile), storage proofs
    EscrowMultisig = 5, // escrow approval/request, multisignature
    NodeInfra = 6,      // node registration + gateway/archival/relay registry
    Bridge = 7,         // cross-chain attestation / mint
    Governance = 8,     // fee votes + signed-release governance
    None = 255,         // uncategorized / always-allowed (Empty, SetTransactPolicy itself, SetBlockLines, admin)
};
constexpr int kTxCategoryCount = 9;   // Payments..Governance

// Map a transaction type to its umbrella. Uncategorized/admin types default to None (never refusable),
// so a policy can never accidentally block a critical or unknown tx. Has a default → no -Werror=switch.
inline TxCategory TransactionCategoryOf(TransactionType t) {
    switch (t) {
        case TransactionType::SendZBC: case TransactionType::SendZBCBatch: case TransactionType::LiquidPayment:
        case TransactionType::LiquidPaymentStop: case TransactionType::CreateTrigger:
        case TransactionType::CancelTrigger: case TransactionType::ScheduledTransfer:
        case TransactionType::CancelSchedule: case TransactionType::ReassignSchedule:
        case TransactionType::CreateVoucher: case TransactionType::ClaimVoucher: case TransactionType::ExtendVoucher:
        case TransactionType::OfferReplyAllowance: case TransactionType::AllowanceReply:
            return TxCategory::Payments;
        case TransactionType::CreateApp: case TransactionType::JoinApp:
        case TransactionType::AppMove: case TransactionType::ResignApp:
        case TransactionType::ClaimAppTimeout: case TransactionType::SettleApp:
            return TxCategory::Apps;
        case TransactionType::IssueToken: case TransactionType::TransferToken: case TransactionType::TransferTokenBatch:
        case TransactionType::MintToken: case TransactionType::BurnToken:
        case TransactionType::FinanceToken:
            return TxCategory::Tokens;
        case TransactionType::CreateSwapOffer: case TransactionType::AcceptSwapOffer:
        case TransactionType::CancelSwapOffer: case TransactionType::CreateMarket:
        case TransactionType::PlaceOrder: case TransactionType::CancelOrder: case TransactionType::PlaceStopOrder:
            return TxCategory::Exchange;
        case TransactionType::SetupAccountDataset: case TransactionType::RemoveAccountDataset:
        case TransactionType::AddPrepaidStorage: case TransactionType::StoreFile: case TransactionType::FundStoredFile:
        case TransactionType::SubmitStorageProof: case TransactionType::SubmitStorageProofBatch:
        case TransactionType::TransferDataset:
        case TransactionType::SetDatasetPolicy: case TransactionType::AcceptDataset:
        case TransactionType::DeleteDataset: case TransactionType::DFSCreateFile:
        case TransactionType::DFSUpdateFile: case TransactionType::DFSDeleteFile:
            return TxCategory::DataStorage;
        case TransactionType::ApprovalEscrow: case TransactionType::EscrowRequest:
        case TransactionType::DeclineEscrowRequest: case TransactionType::MultiSignature:
        case TransactionType::ApproveEscrowWhen:
            return TxCategory::EscrowMultisig;
        case TransactionType::QueueAttendance: case TransactionType::EquivocationReport: case TransactionType::RollCall:
        case TransactionType::SpineEquivocationReport:
        case TransactionType::NodeRegistration: case TransactionType::NodeRegistrationUpdate:
        case TransactionType::RemoveNodeRegistration: case TransactionType::ClaimNodeRegistration:
        case TransactionType::RegisterGateway: case TransactionType::GatewayHeartbeat:
        case TransactionType::UnregisterGateway: case TransactionType::RegisterArchival:
        case TransactionType::UnregisterArchival: case TransactionType::RegisterRelay:
        case TransactionType::UnregisterRelay:
            return TxCategory::NodeInfra;
        case TransactionType::AttestEvent:
            return TxCategory::Bridge;
        case TransactionType::FeeVoteCommitment: case TransactionType::FeeVoteReveal:
        case TransactionType::RegisterRelease: case TransactionType::ReleaseAuthorityPropose:
        case TransactionType::ReleaseAuthorityAccept: case TransactionType::RevokeRelease:
        case TransactionType::SetConsensusParam:
            return TxCategory::Governance;
        default:
            return TxCategory::None;  // Empty, SetTransactPolicy, and any uncategorized/admin tx
    }
}

// Account types (matching Go model.AccountType in accountType.pb.go)
enum class AccountType : int32_t {
    ZbcAccount        = 0,  // ZbcAccountType - Native ZooBC account
    // NOTE: BTCAccount (1) is legacy/ambiguous (20-byte payload without script type).
    // New BTC script types use distinct IDs so the original Bitcoin address can be
    // reconstructed exactly (bridge correctness).
    BTCAccount        = 1,  // BTCAccountType - Legacy/ambiguous BTC hash payload (20 bytes)
    EmptyAccount      = 2,  // EmptyAccountType - Placeholder/uninitialized
    EstoniaEidAccount = 3,  // EstoniaEidAccountType - Estonian eID
    ETHAccount        = 4,  // ETHAccountType - Ethereum-style address

    // Bitcoin script subtypes (ZooBC extension; fixed payload sizes for tx parsing)
    BTCP2PKHAccount   = 5,  // 20-byte payload (hash160(pubkey)), Base58 "1..."
    BTCP2SHAccount    = 6,  // 20-byte payload (hash160(script)), Base58 "3..."
    BTCP2WPKHAccount  = 7,  // 20-byte payload (witness v0 program), Bech32 "bc1q..."
    BTCP2WSHAccount   = 8,  // 32-byte payload (witness v0 program), Bech32 "bc1q..."
    BTCP2TRAccount    = 9,  // 32-byte payload (witness v1 program), Bech32m "bc1p..."

    // ZooBC object addresses (ROADMAP §C): an on-chain DataSet gets a fundable,
    // Reed-Solomon "ZBS_" address derived from its creating tx hash (32-byte payload).
    // It can hold a ZBC balance (receive SendZBC) but never signs — funds are consumed
    // by storage-financing/return, not by a recipient signature.
    DataSetAccount    = 10, // 32-byte payload (creating tx hash), human prefix "ZBS"

    // Multichain mirror accounts (docs/MULTICHAIN_ACCOUNTS.md): a foreign-chain address held
    // verbatim as a distinct ZooBC account, so a bridge deposit credits the depositor's SAME
    // source address. Solana = 32-byte ed25519 pubkey (same scheme as ZBC), base58 display.
    SolanaAccount     = 11, // 32-byte payload (ed25519 pubkey), native Solana base58 address

    // Polkadot / Substrate: the 32-byte AccountId (SS58-encoded for display). Receives transfers now;
    // SPEND needs an sr25519 (Schnorrkel) verifier — vendored separately. Default Polkadot keys are
    // sr25519, but ed25519-keyed accounts share this AccountId space too.
    PolkadotAccount   = 12  // 32-byte payload (AccountId), SS58 address (prefix 0 = Polkadot)
};

// Node registration status (matches Go model.NodeRegistrationState in nodeRegistration.pb.go)
// IMPORTANT: Values must match Go exactly for cross-node compatibility
enum class NodeRegistrationStatus : uint32_t {
    Registered = 0,   // NodeRegistered - node is registered and active, can participate in consensus
    Queued     = 1,   // NodeQueued - node is in admission queue, pending registration
    Deleted    = 2    // NodeDeleted - node has been removed or claimed
};

// Receipt datum types (matches Go constant/receipt.go)
// CRITICAL: Values must match Go exactly for cross-node compatibility
// Go: ReceiptDatumTypeBlock = 1, ReceiptDatumTypeTransaction = 2
enum class ReceiptDatumType : uint32_t {
    BlockData        = 1,   // ReceiptDatumTypeBlock - receipt for block data
    TransactionData  = 2    // ReceiptDatumTypeTransaction - receipt for transaction data
};

// Common type aliases
using Hash      = std::vector<uint8_t>;  // 32 bytes
using Signature = std::vector<uint8_t>;  // 64 bytes
using PublicKey = std::vector<uint8_t>;  // 32 bytes
using Address   = std::vector<uint8_t>;  // Variable length

// Convert enum to string (ChainTypeID is in chain_type.h)

// Every TransactionType has a name here. There is deliberately NO default case: a TU compiled with
// -Werror=switch (tests/ledger_events_test.cpp) fails to build when a type is added to the enum
// without a name, so /blockchain/rules and every other caller never serve "Unknown" for a real type.
// The return after the switch is only for a value outside the enum (a wire number no type has).
inline const char* TransactionTypeToString(TransactionType type) {
    switch (type) {
        case TransactionType::Empty: return "EmptyTransaction";
        case TransactionType::SendZBC: return "SendZBCTransaction";
        case TransactionType::NodeRegistration: return "NodeRegistrationTransaction";
        case TransactionType::SetupAccountDataset: return "SetupAccountDatasetTransaction";
        case TransactionType::ApprovalEscrow: return "ApprovalEscrowTransaction";
        case TransactionType::MultiSignature: return "MultiSignatureTransaction";
        case TransactionType::LiquidPayment: return "LiquidPaymentTransaction";
        case TransactionType::FeeVoteCommitment: return "FeeVoteCommitmentVoteTransaction";
        case TransactionType::AddPrepaidStorage: return "AddPrepaidStorageTransaction";
        case TransactionType::IssueToken: return "IssueTokenTransaction";
        case TransactionType::TransferToken: return "TransferTokenTransaction";
        case TransactionType::MintToken: return "MintTokenTransaction";
        case TransactionType::BurnToken: return "BurnTokenTransaction";
        case TransactionType::FinanceToken: return "FinanceTokenTransaction";
        case TransactionType::CreateTrigger: return "CreateTriggerTransaction";
        case TransactionType::CancelTrigger: return "CancelTriggerTransaction";
        case TransactionType::AttestEvent: return "AttestEventTransaction";
        case TransactionType::CreateSwapOffer: return "CreateSwapOfferTransaction";
        case TransactionType::AcceptSwapOffer: return "AcceptSwapOfferTransaction";
        case TransactionType::CancelSwapOffer: return "CancelSwapOfferTransaction";
        case TransactionType::CreateMarket: return "CreateMarketTransaction";
        case TransactionType::PlaceOrder: return "PlaceOrderTransaction";
        case TransactionType::CancelOrder: return "CancelOrderTransaction";
        case TransactionType::CreateApp: return "CreateAppTransaction";
        case TransactionType::JoinApp: return "JoinAppTransaction";
        case TransactionType::AppMove: return "AppMoveTransaction";
        case TransactionType::ResignApp: return "ResignAppTransaction";
        case TransactionType::ClaimAppTimeout: return "ClaimAppTimeoutTransaction";
        case TransactionType::ScheduledTransfer: return "ScheduledTransferTransaction";
        case TransactionType::CancelSchedule: return "CancelScheduleTransaction";
        case TransactionType::ReassignSchedule: return "ReassignScheduleTransaction";
        case TransactionType::RegisterRelease: return "RegisterReleaseTransaction";
        case TransactionType::ReleaseAuthorityPropose: return "ReleaseAuthorityProposeTransaction";
        case TransactionType::ReleaseAuthorityAccept: return "ReleaseAuthorityAcceptTransaction";
        case TransactionType::RevokeRelease: return "RevokeReleaseTransaction";
        case TransactionType::RegisterGateway: return "RegisterGatewayTransaction";
        case TransactionType::GatewayHeartbeat: return "GatewayHeartbeatTransaction";
        case TransactionType::UnregisterGateway: return "UnregisterGatewayTransaction";
        case TransactionType::SettleApp: return "SettleAppTransaction";
        case TransactionType::StoreFile: return "StoreFileTransaction";
        case TransactionType::SubmitStorageProof: return "SubmitStorageProofTransaction";
        case TransactionType::QueueAttendance: return "QueueAttendanceTransaction";
        case TransactionType::EquivocationReport: return "EquivocationReportTransaction";
        case TransactionType::RollCall: return "RollCallTransaction";
        case TransactionType::SpineEquivocationReport: return "SpineEquivocationReportTransaction";
        case TransactionType::CreateVoucher: return "CreateVoucherTransaction";
        case TransactionType::ClaimVoucher: return "ClaimVoucherTransaction";
        case TransactionType::ExtendVoucher: return "ExtendVoucherTransaction";
        case TransactionType::OfferReplyAllowance: return "OfferReplyAllowanceTransaction";
        case TransactionType::AllowanceReply: return "AllowanceReplyTransaction";
        case TransactionType::SetBlockLines: return "SetBlockLinesTransaction";
        case TransactionType::ApproveEscrowWhen: return "ApproveEscrowWhenTransaction";
        case TransactionType::DeclareSource: return "DeclareSourceTransaction";
        case TransactionType::TransferDataset: return "TransferDatasetTransaction";
        case TransactionType::SetDatasetPolicy: return "SetDatasetPolicyTransaction";
        case TransactionType::AcceptDataset: return "AcceptDatasetTransaction";
        case TransactionType::DeleteDataset: return "DeleteDatasetTransaction";
        case TransactionType::RegisterArchival: return "RegisterArchivalTransaction";
        case TransactionType::UnregisterArchival: return "UnregisterArchivalTransaction";
        case TransactionType::RegisterRelay: return "RegisterRelayTransaction";
        case TransactionType::UnregisterRelay: return "UnregisterRelayTransaction";
        case TransactionType::SetTransactPolicy: return "SetTransactPolicyTransaction";
        case TransactionType::SetConsensusParam: return "SetConsensusParamTransaction";
        case TransactionType::FundLongevity: return "FundLongevityTransaction";
        case TransactionType::CancelLongevity: return "CancelLongevityTransaction";
        case TransactionType::CloseLongevity: return "CloseLongevityTransaction";
        case TransactionType::FundStoredFile: return "FundStoredFileTransaction";
        case TransactionType::SetSplitPolicy: return "SetSplitPolicyTransaction";
        case TransactionType::LinkAccount: return "LinkAccountTransaction";
        case TransactionType::UnlinkAccount: return "UnlinkAccountTransaction";
        case TransactionType::SetMemberPermissions: return "SetMemberPermissionsTransaction";
        case TransactionType::TransferGroupControl: return "TransferGroupControlTransaction";
        case TransactionType::NodeRegistrationUpdate: return "UpdateNodeRegistrationTransaction";
        case TransactionType::RemoveAccountDataset: return "RemoveAccountDatasetTransaction";
        case TransactionType::LiquidPaymentStop: return "LiquidPaymentStopTransaction";
        case TransactionType::FeeVoteReveal: return "FeeVoteRevealVoteTransaction";
        case TransactionType::EscrowRequest: return "EscrowRequestTransaction";
        case TransactionType::PlaceStopOrder: return "PlaceStopOrderTransaction";
        case TransactionType::DeclineEscrowRequest: return "DeclineEscrowRequestTransaction";
        case TransactionType::RemoveNodeRegistration: return "RemoveNodeRegistrationTransaction";
        case TransactionType::ClaimNodeRegistration: return "ClaimNodeRegistrationTransaction";
        case TransactionType::DFSCreateFile: return "DFSCreateFileTransaction";
        case TransactionType::DFSUpdateFile: return "DFSUpdateFileTransaction";
        case TransactionType::DFSDeleteFile: return "DFSDeleteFileTransaction";
        case TransactionType::SendZBCBatch: return "SendZBCBatchTransaction";
        case TransactionType::TransferTokenBatch: return "TransferTokenBatchTransaction";
        case TransactionType::SubmitStorageProofBatch: return "SubmitStorageProofBatchTransaction";
    }
    return "Unknown";
}

}  // namespace zoobc

#endif  // ZOOBC_COMMON_TYPES_H
