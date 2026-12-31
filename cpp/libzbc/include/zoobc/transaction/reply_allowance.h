// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Rule reply_allowance (owner decisions D125, D202): the response allowance, a second way to pay a fee. Money a transaction
// carries that its recipient may spend only on the fees of its replies to it, so an account that holds nothing can answer.
//
// OfferReplyAllowance (70), from A to B: amount(i64, above 0) | replies(u16, 1..ALLOWANCE_MAX_REPLIES) |
//   lifetime_blocks(u32, ALLOWANCE_MIN_LIFETIME_BLOCKS..ALLOWANCE_MAX_LIFETIME_BLOCKS), little-endian, exactly 14 bytes. The recipient B is the one who
//   may reply (another account than A's, one that can sign); the message (paid by A by the byte) is the question, the
//   invitation or the challenge. A pays the fee, the amount, and the rent of an ALLOWANCE_RECORD_BYTES record for the whole
//   life to the longevity pool (TransactionValidator::AllowanceRent, the voucher's formula).
// AllowanceReply (71), from B to A: offer_tx_id(i64), exactly 8 bytes; the recipient is the offer's sender account; the
//   message is the answer. Signed by any address of B's account; no survival, no escrow part, no amount. Its fee, the
//   reply's minimum at its block, comes out of what is left of the allowance (the declared fee may be at most that); B's own
//   balance is never touched and no account row is written for B.
//
// The record is one row per version of table `reply_allowance`, keyed by the offer's id. Status 0 open, 1 used up (the
// replies or the amount ran out: the rest went back at once), 2 ended (its end came: the rest went back). A finished
// allowance leaves the state at the prune horizon (transaction/finished_rows.h). The executor's half is
// TransactionExecutor::ExecuteOfferReplyAllowance, ExecuteAllowanceReply and EndReplyAllowances; the validator's, the
// structural checks, AllowanceRent and AllowanceReplyProblem; the pools hold one pending reply per allowance.
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "zoobc/common/result.h"
#include "zoobc/database/database.h"

namespace zoobc {
namespace transaction {
namespace reply_allowance {

constexpr size_t kOfferBodyBytes = 8 + 2 + 4;
constexpr size_t kReplyBodyBytes = 8;

struct OfferBody {
    int64_t amount = 0;
    uint32_t replies = 0;
    uint32_t lifetime_blocks = 0;
};
// The body as the rule allows it (length, amount, count, life), or the words refusing it. Integers only: the same answer at
// admission and in a block, on every build.
Result<OfferBody> ParseOffer(const std::vector<uint8_t>& body);
std::vector<uint8_t> EncodeOffer(const OfferBody& body);
// The offer a reply names (exactly 8 bytes), or the words refusing the body.
Result<int64_t> ParseReply(const std::vector<uint8_t>& body);
std::vector<uint8_t> EncodeReply(int64_t offer_tx_id);

enum class Status : int32_t { Open = 0, UsedUp = 1, Ended = 2 };
const char* StatusName(Status s);

struct Row {
    int64_t id = 0;                  // the OfferReplyAllowance's transaction id
    std::vector<uint8_t> giver;      // the account the offer acted as (the group, for a member): it gets the rest back
    std::vector<uint8_t> replier;    // the account the offer named: any address of it may reply
    int64_t amount = 0;              // what the offer held
    int64_t left = 0;                // what is left for the replies' fees
    uint32_t replies_left = 0;
    uint32_t replies_made = 0;
    int64_t fee_paid = 0;            // what the replies' fees took so far
    int64_t last_reply_id = 0;       // the newest reply it paid (0: none)
    int64_t returned = 0;            // what went back to the giver when it finished
    uint32_t created_height = 0;
    uint32_t expiry_height = 0;      // the first block in which it pays no reply
    uint32_t block_height = 0;       // the height of this version
    Status status = Status::Open;
};

// The table (Blockchain::CreateTables): every node creates it, empty until the rule; it travels in a snapshot from the rule.
Result<void> EnsureTable(database::Database& db);
// The newest version of the allowance of offer `id`; nullopt when the state holds none. A read that fails is an error.
Result<std::optional<Row>> Newest(database::Database& db, int64_t id);
// A new version at `block_height` (a second write at the same height replaces the first).
Result<void> Write(database::Database& db, const Row& row, uint32_t block_height);
// The open allowances whose end is at or below `block_height`, oldest end first, then by id; at most `limit`.
Result<std::vector<Row>> Due(database::Database& db, uint32_t block_height, size_t limit);
// The allowances (newest version) given by, or naming as replier, one of `forms` (the account's address forms), newest
// creation first, then by id; at most `limit`.
Result<std::vector<Row>> OfAccount(database::Database& db, const std::vector<std::vector<uint8_t>>& forms, size_t limit);

// Why a reply to the allowance `row` (nullopt: the state holds no allowance of the named offer) cannot be paid in the block
// at `block_height`, declaring `fee`, a reply's minimum there being `floor`; empty when it can. `from_replier`: the reply is
// signed by an address of the allowance's replier account; `to_giver`: it is sent to the allowance's giver account. The
// executor and admission ask this alone, on the same row.
std::string ReplyProblem(const std::optional<Row>& row, uint32_t block_height, int64_t fee, int64_t floor, bool from_replier,
                         bool to_giver);

}  // namespace reply_allowance
}  // namespace transaction
}  // namespace zoobc
