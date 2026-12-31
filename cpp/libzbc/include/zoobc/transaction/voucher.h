// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Rule claimable_voucher (owner decision D135): ZBC held on the chain under a one-time claim key. The creator's wallet makes
// an Ed25519 key per voucher and prints its secret half as a QR code; whoever holds it first claims the ZBC into any account,
// also one that has never been seen and holds nothing.
//
// CreateVoucher (63): lifetime_blocks(u32) | count(u16) | count x [claim_key(32) | amount(i64)], little-endian, exactly
//   6 + 40 x count bytes, recipient empty. Each voucher holds its amount, a claim allowance (twice a claim's minimum fee at
//   the creating block) and pays the rent of a VOUCHER_RECORD_BYTES record for its lifetime to the longevity pool.
// ClaimVoucher (64): create_tx_id(i64), signed by the voucher's claim key (the sender is that key's native ZBC_ account);
//   the envelope recipient receives. The signing digest SHA3-256("ZBC-TX" || genesis || unsigned bytes) covers the
//   receiver, the voucher's creating transaction, the fee and the time: a claim seen travelling pays one receiver only.
//
// A voucher is one row per version of table `voucher`, keyed by its id: the creating transaction's id and the claim key
// (VoucherId), so the claim key is an attribute, not a chain-wide name: two creations naming one key make two vouchers, each
// claimable by the key's holder, and a creation that copies another's keys takes nothing from it (second reading, M1).
// Status 0 open, 1 claimed, 2 expired. A finished voucher leaves the state at the prune horizon
// (transaction/finished_rows.h). The executor's half is TransactionExecutor::ExecuteCreateVoucher, ExecuteClaimVoucher
// and ExpireVouchers; the validator's, the structural checks, the fee floor, VoucherCosts and VoucherClaimProblem.
//
// Rule voucher_holds_tokens (bundle 607, owner decision D166): a voucher may hold a genesis coin or a user token. The
// token form of CreateVoucher names the token once: lifetime_blocks(u32) | count(u16) | token_id(i64, not 0; negative ids name tokens too) |
// count x [claim_key(32) | units(i64, above 0)], exactly 14 + 40 x count bytes (no ZBC body has that length). The record
// gets the column token_id (0 = ZBC); its amount is then the token's units; the allowance and the rent stay ZBC. The
// units are the creator's until a claim: the token's expiry payout reads the open vouchers as its eighth place
// (transaction/token_expiry_walk.h), and while a token is being paid out no voucher of it moves.
//
// Rule voucher_life_extended (bundle 607, D166): ExtendVoucher (65), from any account:
// create_tx_id(i64) | claim_key(32) | extra_blocks(u32), exactly 44 bytes (the first 40 are the voucher's id). The end
// moves by extra_blocks, at most VOUCHER_MAX_LIFETIME_BLOCKS past the extending block; the sender pays the record's rent
// for the added blocks to the longevity pool and tops the claim allowance up to that block's when the one held is lower.
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "zoobc/common/result.h"
#include "zoobc/database/database.h"
#include "zoobc/transaction/account_state.h"

namespace zoobc {
namespace transaction {
namespace voucher {

constexpr size_t kClaimKeyBytes = 32;
constexpr size_t kEntryBytes = kClaimKeyBytes + 8;
constexpr size_t kCreateHeaderBytes = 4 + 2;
constexpr size_t kClaimBodyBytes = 8;
constexpr size_t kTokenCreateHeaderBytes = kCreateHeaderBytes + 8;   // rule voucher_holds_tokens: the token's id after the count
constexpr size_t kExtendBodyBytes = 8 + kClaimKeyBytes + 4;          // rule voucher_life_extended

struct Entry {
    std::vector<uint8_t> claim_key;   // the Ed25519 public key whose secret half the QR code carries
    int64_t amount = 0;
};
struct CreateBody {
    uint32_t lifetime_blocks = 0;
    int64_t token_id = 0;             // 0: ZBC (the body's first form); any other (negative too): the token every entry's amount is units of
    std::vector<Entry> entries;
};

// The body as the rule allows it (length, count, lifetime, amounts, distinct keys), or the words refusing it. Judged on the
// bytes alone, with integer comparisons only: the same answer at admission and in a block, on every build of the node.
// `token_form`: whether rule voucher_holds_tokens is in force where the body is judged; without it only the ZBC form is a
// body, in the words it always had.
Result<CreateBody> ParseCreate(const std::vector<uint8_t>& body, bool token_form);
// A pool's care for the creator, never a rule of the chain: the first key that is no Ed25519 point able to sign a claim
// (its voucher could only wait for its end), or 0 when every key can. Staging asks it once per transaction, last.
size_t FirstKeyThatCannotSign(const CreateBody& body);
std::vector<uint8_t> EncodeCreate(const CreateBody& body);
// The creating transaction's id a claim names (exactly 8 bytes), or the words refusing the body.
Result<int64_t> ParseClaim(const std::vector<uint8_t>& body);
std::vector<uint8_t> EncodeClaim(int64_t create_tx_id);
// Rule voucher_life_extended: an ExtendVoucher's body (exactly 44 bytes, extra_blocks 1 to VOUCHER_MAX_LIFETIME_BLOCKS), or
// the words refusing it.
struct ExtendBody {
    int64_t create_tx_id = 0;
    std::vector<uint8_t> claim_key;
    uint32_t extra_blocks = 0;
};
Result<ExtendBody> ParseExtend(const std::vector<uint8_t>& body);
std::vector<uint8_t> EncodeExtend(const ExtendBody& body);
// The claim key a ClaimVoucher's sender carries: the 32-byte key of a native ZBC account (type 0); empty for any other.
std::vector<uint8_t> ClaimKeyOf(const std::vector<uint8_t>& sender);

enum class Status : int32_t { Open = 0, Claimed = 1, Expired = 2 };
const char* StatusName(Status s);

// A voucher's id: the creating transaction's id (8 bytes, little-endian) followed by the claim key (32 bytes).
std::vector<uint8_t> VoucherId(int64_t create_tx_id, const std::vector<uint8_t>& claim_key);

struct Row {
    std::vector<uint8_t> claim_key;
    std::vector<uint8_t> creator;        // the account its CreateVoucher acted as (the group, for a member)
    std::vector<uint8_t> receiver;       // the account its claim named; empty while open or expired
    int64_t token_id = 0;                // rule voucher_holds_tokens: 0 = ZBC, else the token `amount` is units of
    int64_t amount = 0;
    int64_t claim_fee = 0;               // the claim allowance held with it (ZBC, whatever the voucher holds)
    int64_t create_tx_id = 0;
    int64_t claim_tx_id = 0;
    int64_t fee_paid = 0;                // what its claim's fee took from the allowance
    uint32_t created_height = 0;
    uint32_t expiry_height = 0;          // the first block in which it can no longer be claimed
    uint32_t block_height = 0;           // the height of this version
    Status status = Status::Open;
};

// The table (Blockchain::Initialize): every node creates it, empty until the rule; it travels in a snapshot from the rule.
Result<void> EnsureTable(database::Database& db);
// The newest version of the voucher with this id (VoucherId), nullopt when the state holds none. A read that fails is an
// error.
Result<std::optional<Row>> Newest(database::Database& db, const std::vector<uint8_t>& voucher_id);
// The order of the vouchers under one claim key (third reading N1 and its last pass): first those open before their end at
// `open_at` (a claim sent now lands there at the earliest), the largest yield first (what a claim paying `floor` would leave
// the receiver: the amount, less what the allowance cannot cover of the floor), then the others (claimed, ended); within
// each, oldest creation first, then by id. Ended copies can never push an open voucher off a page, and a copy placed ahead
// of a voucher must yield at least as much, which its claim pays the card holder.
// A row's place in that order: what a page's cursor carries (the last row's key), so the next page starts after it whatever
// changed between the reads.
struct KeyOrder { int group = 0; int64_t yield = 0; uint32_t created_height = 0; std::vector<uint8_t> voucher_id; };
KeyOrder OrderOf(const Row& row, uint32_t open_at, int64_t floor);
// At most `limit` vouchers under the key in that order, after `after` when given.
Result<std::vector<Row>> UnderKey(database::Database& db, const std::vector<uint8_t>& claim_key, uint32_t open_at, int64_t floor,
                                  size_t limit, const std::optional<KeyOrder>& after = std::nullopt);
// How many vouchers are under one claim key: open before their end at `open_at`, and in all.
struct KeyCount { size_t open = 0, total = 0; };
Result<KeyCount> CountUnderKey(database::Database& db, const std::vector<uint8_t>& claim_key, uint32_t open_at);
// A new version at `block_height` (a second write at the same height replaces the first).
Result<void> Write(database::Database& db, const Row& row, uint32_t block_height);
// The open vouchers whose end is at or below `block_height`, oldest end first, then by id; at most `limit`.
// `waiting_tokens_sql`: an SQL subquery of token ids whose vouchers wait (rule voucher_holds_tokens: the tokens being
// paid out, token_freeze::FrozenTokensSql); empty: none, and the statement is the one it was before the rule.
Result<std::vector<Row>> Due(database::Database& db, uint32_t block_height, size_t limit, const std::string& waiting_tokens_sql = std::string());
// The vouchers (newest version) whose creator is one of `creator_forms`, newest first; at most `limit`.
Result<std::vector<Row>> OfCreator(database::Database& db, const std::vector<std::vector<uint8_t>>& creator_forms, size_t limit);

// Why a claim of the voucher `row` (nullopt: the state holds no voucher of the named creation under the signing key) cannot
// succeed in the block at `block_height`, declaring `fee`; empty when it can. The executor and admission ask this alone. A
// claim may declare up to what the voucher holds (amount and allowance): the fee the block takes is its minimum.
// Rule voucher_holds_tokens: a token voucher pays its claim's fee out of the allowance alone (never in units), so the
// declared fee is at most the allowance; `asset` is the state of its token at that block (AssetState{} for ZBC), and
// `to_creator` whether the claim pays the creator's own account (the cancel), which an expired token's units may reach.
struct AssetState {
    bool frozen = false;    // being paid out (rule token_expiry_frozen): nothing of it moves
    bool expired = false;   // its persistence has run out (rule expired_token_units_stay): its units pass to no other account
};
// The state of token `token_id` in the block at `height` (AssetState{} for ZBC, for an unknown token and below the rules).
AssetState AssetStateOf(const AccountState& as, int64_t token_id, uint32_t height);
// Rule voucher_holds_tokens: why a token creation cannot hold its units in the block at `height` (the token is unknown,
// expired or being paid out, an amount is no multiple of its step, the creator holds too few); empty when it can, and
// for a ZBC creation. The executor's paid no-ops, asked at admission in the same words.
std::string CreateTokenProblem(const AccountState& as, const CreateBody& body, const std::vector<uint8_t>& creator, uint32_t height);
std::string ClaimProblem(const std::optional<Row>& row, uint32_t block_height, int64_t fee, const AssetState& asset = AssetState{},
                         bool to_creator = false);
// Rule voucher_life_extended: why an ExtendVoucher adding `extra_blocks` to the voucher `row` cannot do it in the block at
// `block_height`; empty when it can.
std::string ExtendProblem(const std::optional<Row>& row, uint32_t block_height, uint32_t extra_blocks, const AssetState& asset = AssetState{});

// Where a claim's money goes when the block takes `fee` (the claim's minimum, at most amount + allowance): the allowance pays
// the fee first; a fee above it (the fee scale voted up since the creation) takes the shortfall out of the amount, so the
// receiver gets the amount less the shortfall (second reading); the allowance's rest goes back to the creator.
// to_receiver + to_creator + fee == amount + allowance. A token voucher (ClaimProblem let its fee be at most the
// allowance): to_receiver is all its units, shortfall 0, to_creator + fee == allowance.
struct Split { int64_t fee = 0, from_allowance = 0, shortfall = 0, to_receiver = 0, to_creator = 0; };
Split SplitOf(const Row& row, int64_t fee);

}  // namespace voucher
}  // namespace transaction
}  // namespace zoobc
