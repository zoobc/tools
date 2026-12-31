// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// FundLongevity: the stated-target body and the one check every node makes of it (rule
// `longevity_stated_target`, consensus/rule_activation.h; docs/FEE_RULES.md "FundLongevity: stated
// target"). Shared by the executor (the authority) and mempool admission, so the two can never
// disagree.
//
// The bug it closes (DESIGN-2026-09-23-unified-survival.md finding 4). A first funding captured the
// target's billable size and its block height from the node's OWN zbc_transaction table, and "the
// target is present" was checked only at admission, which block validation does not run. That table
// is locally prunable: a node with keep_all_history, or one that simply had not pruned yet, still
// held a target the others had deleted. Mined by such a producer, the funding recorded the real size
// and window on its node and 1 byte and the funding block's window on every other, and the rent drawn
// from then on differed by node. That is a balance fork.
//
// The rule. The sponsor states the two numbers in the body, so they are signed and identical on every
// node. A first funding is accepted only when every node can check them against the same data: the
// target must be YOUNGER THAN ONE SNAPSHOT INTERVAL (block_height - target_height < interval). Every
// node holds every transaction in that window:
//   - a running node prunes transactions below snapshot N-1, which is at most tip - interval;
//   - a node that joined from a snapshot received its RecentTransactions, which reach back at least one
//     interval below the snapshot (go_snapshot_service.cpp, the "tiling floor"), and every block after it.
// Inside the window the stated values are compared with the target's row; outside it nothing is
// read at all. Either way a funding that cannot be verified, or does not match, is a fee-floor no-op
// on every node alike. A top-up needs no target: it inherits the size and window the record already
// holds, and its stated bytes must equal the record's.
#include <cstdint>
#include <string>
#include "zoobc/model/transaction.h"
#include <vector>

#include "zoobc/database/database.h"

namespace zoobc {
namespace transaction {
namespace longevity_rules {

constexpr size_t kLegacyBodySize = 16;   // target_tx_id i64 | amount i64 (below the rule)
constexpr size_t kStatedBodySize = 28;   // ... | target_height u32 | target_bytes i64 (from the rule)

struct FundBody {
    int64_t target = 0;
    int64_t amount = 0;
    bool stated = false;          // the 28-byte form
    uint32_t target_height = 0;   // the block the target is in
    int64_t target_bytes = 0;     // LENGTH(body) + LENGTH(message) of the target
};

// Parses the form the rule in force at `block_height` requires: 16 bytes below it, 28 from it. False =
// wrong size for that height (a structural error).
bool ParseFundBody(const std::vector<uint8_t>& b, bool stated_rule_active, FundBody& out);

// The billable size of a transaction, as SQL over zbc_transaction. The quote endpoint uses the same
// expression, so what a wallet is told to state is what the executor compares with.
const char* BillableBytesSql();
// The billable size judged at `at_height`: from rule escrow_bytes_priced the escrow part the row keeps (escrow_bytes,
// up to the instruction cap) counts with the body and the message, as it does in the fee floor; below it,
// BillableBytesSql(). The size of a transaction in memory, the same number: BillableBytes.
std::string BillableBytesSqlAt(uint32_t at_height);
int64_t BillableBytes(const model::Transaction& tx, uint32_t at_height);

// main_snapshot_interval from consensus_parameters, else the compiled default; never 0. The same
// number the executor derives the free window and the billing period from.
uint32_t SnapshotInterval(database::Database* db);

// THE free window, in one place (gap 6 of wallet prompt 12): a record is kept free until two
// snapshot intervals after `from_height` (the block the target is in; for a header survival, the
// block it lands in). The executor opens records with it and the API quotes with it, so the date a
// wallet shows is the height the executor writes. Clamped to u32.
uint32_t FreeUntilHeight(uint32_t from_height, uint32_t snapshot_interval);

// The last block a FIRST funding of a target at `target_height` is accepted in (InsideFirstFundingWindow
// is true up to and including it). The quote's first_funding_last_height.
uint64_t FirstFundingLastHeight(uint32_t target_height, uint32_t snapshot_interval);

// The rent period of a longevity record, in blocks: `longevity_billing_period_blocks` when a
// deployment sets one, else main_snapshot_interval (the row as stored), else the compiled default.
// BlockService bills with it and the API reports it, so the two cannot drift.
uint32_t BillingPeriod(database::Database* db);

// The window a first funding must fall in: target_height < block_height and
// block_height - target_height < snapshot_interval.
bool InsideFirstFundingWindow(uint32_t target_height, uint32_t block_height, uint32_t snapshot_interval);

// Why a FIRST funding stated this way is not accepted at `block_height`, or "" when it is. Reads the
// target's row only inside the window. `db` may be null (then only the window is checked).
std::string FirstFundingProblem(database::Database* db, const FundBody& f, uint32_t block_height,
                                uint32_t snapshot_interval);

// Whether a FundLongevity at `block_height` on a target whose record is (found, payload_bytes, deposit) is a TOP-UP
// (it states the size on record and needs no target) or is judged as a FIRST funding (FirstFundingProblem).
// Rule `longevity_dry_record_first_funding`: a record that holds no deposit is not topped up; a funding of it is
// judged as a first funding. A record that ran dry, was closed or cancelled keeps its transaction on a node only
// until that node's prune reaches the row, and a node restored from a later snapshot never gets it: a top-up of
// such a record made the transaction funded again on every node while only some held its row and its block's
// header, so they wrote other snapshot bytes for good. Inside the first-funding window every node holds the row.
// Below the rule: any record with a size is topped up, as before.
bool JudgedAsTopUp(bool record_found, int64_t record_payload_bytes, int64_t record_deposit, uint32_t block_height);

// The sender address of the target's row (empty if absent). Rule `survival_field`: read ONLY for a
// first funding that FirstFundingProblem accepted, i.e. inside the window every node holds the target,
// so every node records the same owner.
std::vector<uint8_t> TargetSender(database::Database* db, int64_t target_tx_id);

}  // namespace longevity_rules
}  // namespace transaction
}  // namespace zoobc
