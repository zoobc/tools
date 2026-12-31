// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once

// Rule bridge_coin_listed_by_vote (bundle 700; D224: "the bridge nodes may add a coin to an open bridge by vote").
// While a bridge to Ethereum is open, the bridge nodes
// list a coin, or change a listed coin's figures, by a vote whose every yes is the member's part of the signature the
// custody contract takes (setToken): there is no "voted yes but never signed".
//
//   ZBCOIN3:ethereum:<native | asset 40 hex>:<change dec>
//       value  <symbol>.<foreign decimals dec>.<min deposit dec>.<daily ceiling dec>.<daily share dec>.<1|0>:<part 192 hex>
//
// (amounts in ZooBC units, the share in hundredths of a percent, 1 = deposits open). A fee-free AttestEvent from the
// node key of a counting member of the set in force. `change` 0 lists a token nobody listed; n is the coin's count of
// changes + 1. The first yes of a period is the proposal (the coordinator's ruling on the design's question 1,
// provisional: only this file's JudgeVote decides who may send one).
//
// What is derived, never voted: the coin's ZooBC decimals (min(8, foreign decimals)), its token id
// (bridge_set::ProposedTokenId of the asset), its custody account (bridge_rules::CustodyAccount of that id, fixed at
// the listing), its smallest withdrawal (the smallest deposit) and the message's deadline: the period's deadline, a
// row of state (bridge_coin_period) written at the end of the period's first block while a bridge is open (or, when
// that block wrote none, of the period's first block that does): that block's own time + 15 s x
// bridge_set_period_blocks + 14 days, on Ethereum's clock, so that every vote of a period signs the same message and a
// raise the contract makes wait 7 days can still be delivered. No consensus path reads an older block's time: the row
// travels in a snapshot and is rolled back by its height. A vote in a period with no row yet stores nothing.
//
// The count: at the first block of a period (not in survival mode), the votes of the period that ended; figures with
// the parts of more than two thirds of the keys of the set in force (floor(2n/3) + 1 of its n keys, each a counting
// member's) pass: a listing writes the token (supply 0) and its bridge_coin row, a change writes a row of
// bridge_coin_change that every reader of the coin's figures takes from then on (the bridge_coin row itself is never
// changed, so a snapshot of a height carries the same rows whenever it is built). After a change passed, a member of
// the set in force that has no part of it stored may add its part (the same id and figures), so that the signature
// stays deliverable whatever the set becomes.
//
// A change the contract never took (R2 of the second reading: nobody delivered it in time, or the contract refused a
// listing, e.g. for its decimals): the chain does not learn what Ethereum took, so once the coin's newest passed change
// has lapsed (its deadline more than kLapseSeconds below the time that fixed the running period's deadline: the
// contract refuses it by then) any number up to it may be voted again in that period with the period's deadline (the
// keeper signs only the number the contract waits for). Its count writes a newer row of that number, which every
// reader takes (the newest row by its block) and which ends the numbers above it; a re-vote of a lapsed listing keeps
// the symbol and may state other decimals while the coin has no supply. So one message stands deliverable for each
// number at any time.
//
// This module is routed through bridge_set_state (RoutedWith, AttestationProblem, ApplyAttestation): the fee-free id
// list (fee_free_attestation.h) and the node's door take it from there.

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "zoobc/common/result.h"
#include "zoobc/database/database.h"
#include "zoobc/transaction/account_state.h"
#include "zoobc/transaction/bridge_set.h"
#include "zoobc/transaction/bridge_v2.h"

namespace zoobc {
namespace transaction {
namespace bridge_coin_vote {

constexpr char kRule[] = "bridge_coin_listed_by_vote";
constexpr uint32_t kCastsAPeriod = 4;                    // the votes of one member for one asset and change that a period stores
constexpr uint32_t kChangesAPeriod = 8;                  // the assets and changes one member votes on in a period
constexpr uint64_t kDeadlineSeconds = 14 * 86400;        // after the period's nominal end
constexpr uint32_t kBlockSeconds = 15;
constexpr uint32_t kRaiseWaitBlocks = 7 * 5760;          // a figure goes up at most once in 7 days of blocks
constexpr int64_t kRaiseShareStep = 500;                 // ... the share by at most 5 points (the contract's RAISE_SHARE_STEP)
constexpr uint64_t kLapseSeconds = 86400;                // a passed change lapsed: its deadline is this far below a period's start

void EnsureSchema(database::Database& db);

bool IsCoinVote(const std::string& event_id);
bool RoutedWith(const std::string& event_id, const std::function<bool(const char* rule)>& active);

// Why a vote from `sender` would store nothing in the block at `block_height` ("" when it would be stored). An error
// with code bridge_set_state::kInvalidCode: the transaction's own bytes are wrong (its spelling, or a part that is not
// the member's signature of the message): refused at admission, and a block that carries it is invalid.
Result<std::string> AttestationProblem(const AccountState& accounts, const std::vector<uint8_t>& sender, const std::string& event_id,
                                       const std::string& value, uint32_t block_height);
Result<void> ApplyAttestation(AccountState& accounts, const std::vector<uint8_t>& sender, const std::string& event_id,
                              const std::string& value, uint32_t block_height);

// The count of the period that ended, at the end of a period's first block, then the running period's deadline row
// when it has none (from `block_time`, the time of the block being applied). The lines are for the log.
Result<std::vector<std::string>> ProcessAtBlockEnd(AccountState& accounts, uint32_t height, int64_t block_time);

// A change that passed (a listing is change 0).
struct Change {
    bool found = false;
    std::string asset;                   // "native" or "0x" + 40 lower-case hex
    uint64_t change = 0;
    int64_t token_id = 0;
    bridge_v2::CoinFigures figures;
    uint64_t deadline = 0;               // Ethereum's clock, seconds
    bridge_set::Hash32 digest{};         // the contract's tokenDigest of the message
    bool raised = false;                 // the ceiling or the share went up
    uint32_t period_first = 0;           // the first block of the period whose votes passed it
    uint32_t passed_height = 0;
};
Result<Change> ChangeOf(database::Database& db, const std::string& asset, uint64_t change);
// The newest change of a coin at or below `as_of`; found false when the coin's figures are its opening's.
Result<Change> NewestChange(database::Database& db, const std::string& asset, uint32_t as_of = UINT32_MAX);
// Every passed change in force, by asset and change.
Result<std::vector<Change>> Changes(database::Database& db);
// Whether `c`, its coin's newest change, has lapsed for a vote in the block at `height` (its number and those below
// may then be voted again).
Result<bool> Lapsed(database::Database& db, const Change& c, uint32_t height);
// The figures a reader of bridge_coin takes: the newest change's over the row's (min_deposit, min_withdrawal,
// daily_ceiling, daily_share, deposits_open, change).
Result<void> ApplyNewestChange(database::Database& db, AccountState::BridgeCoin& coin);

// The message of a vote or of a passed change as the contract takes it, with its digest. found false when the bridge
// is not open or an amount cannot be written in the token's base units.
struct Message {
    bool found = false;
    bridge_v2::Domain domain;
    bridge_set::Token token;
    bridge_set::Hash32 digest{};
};
Result<Message> MessageOf(const AccountState& accounts, const std::string& asset, uint64_t change, int64_t token_id,
                          const bridge_v2::CoinFigures& figures, uint64_t deadline);

// The stored parts of (asset, change) in the period `period_first` with exactly `figures`, by key.
Result<std::vector<bridge_set::StoredPart>> Parts(database::Database& db, const std::string& asset, uint64_t change, uint32_t period_first,
                                                  const std::string& figures);
// The call data of setToken for a passed change against the set in force at `as_of`; no value until the keys of that
// set with a stored part number more than two thirds of it.
Result<std::optional<bridge_set::Bytes>> Calldata(const AccountState& accounts, const Change& change, uint32_t as_of, uint32_t* signers = nullptr,
                                                  uint32_t* needed = nullptr);

// What the route /api/v1/bridge/coins/votes shows: the votes of the running period and of the one before, by asset,
// change and figures, and every passed change.
struct VoteView {
    std::string asset;
    uint64_t change = 0;
    std::string figures;                 // the value's part before the ':'
    uint32_t period_first = 0, period_end = 0;   // the period's first block and the block that counts it
    uint32_t parts = 0;                  // keys of the set in force, of counting members, with a part of these figures
    uint32_t keys = 0, needed = 0;
    bool passed = false;
    std::string problem;                 // why it would not pass at its count, whatever the votes ("" when it would)
    std::vector<int64_t> nodes;          // the members whose part is stored
};
Result<std::vector<VoteView>> VoteViews(AccountState& accounts, uint32_t tip);

// The period a vote in the block at `height` belongs to, and the deadline its message carries (no value while the
// period has no deadline row: before the end of its first block).
struct Period {
    uint32_t blocks = 0;                 // bridge_set_period_blocks
    uint32_t first = 0;                  // the period's first block
    uint32_t counted_at = 0;             // the block whose end counts it (the next period's first block)
    std::optional<uint64_t> deadline;
    uint64_t start_time = 0;             // the time of the block that wrote the row (0: no row)
};
Result<Period> PeriodOf(database::Database& db, uint32_t height);

// Whether `symbol` (upper case) is named by a vote stored in the period of `height` or the one before (rule
// bridge_coin_symbol_kept keeps such a name from user tokens while it is voted on).
Result<bool> SymbolVotedOn(database::Database& db, const std::string& symbol, uint32_t height);

}  // namespace bridge_coin_vote
}  // namespace transaction
}  // namespace zoobc
