// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Shared, STATELESS ScheduledTransfer rules — the single source of truth used by BOTH the mempool
// validator (TransactionValidator) and the state executor (TransactionExecutor). Mirrors
// app_rules.h: keeping these checks in one place guarantees a schedule the executor would reject
// is also rejected at mempool admission, so a malformed/out-of-range schedule can never reach a
// block and cause a "Failed to finalize block" / state-divergence error. Nothing here touches
// chain state.
#include <cstdint>
#include <vector>

#include "zoobc/common/result.h"

namespace zoobc {
namespace transaction {

// Parsed ScheduledTransfer body. Layout (all little-endian):
// token_id(8) | per_fire_amount(8) | interval_seconds(8) | remaining_fires(4) | cliff_seconds(8)
// | funding_mode(1) | cancel_policy(1) | end_time(8) | reserved(1)
struct ScheduledTransferBody {
    int64_t token_id = 0;
    int64_t per_fire_amount = 0;
    int64_t interval_seconds = 0;
    int64_t cliff_seconds = 0;
    int64_t end_time = 0;
    int32_t remaining_fires = 0;
    int32_t funding_mode = 0;
    int32_t cancel_policy = 0;
    // Per spec §4, must be exactly 0 today: reserved so the byte can gain meaning in a future
    // version without silently accepting an old-but-different body under the same tx type.
    uint8_t reserved = 0;
};

namespace schedule_rules {

// Deserialize a ScheduledTransfer body per the fixed layout above. Returns false on truncation.
bool ParseScheduledTransfer(const std::vector<uint8_t>& b, ScheduledTransferBody& o);

// Full stateless validity of a ScheduledTransfer body: positive per-fire amount, fire count in
// 1..constants::SCHEDULE_MAX_FIRES, an interval required whenever more than one fire is requested,
// times in [0, constants::SCHEDULE_MAX_SECONDS] (cliff_seconds/interval_seconds/end_time — bounded
// so the fire_time = current_block_timestamp_ + cliff_seconds / += interval_seconds arithmetic
// can't be handed a value that pushes it toward overflow), known funding_mode/cancel_policy enum
// values, non-negative token_id (any token id when `any_token_id`: rule schedule_any_token_id, which the callers ask at the
// block's height), reserved == 0 (forward-compat, spec §4), and no overflow in
// per_fire_amount * remaining_fires. Does NOT check balances, funding, or chain state — those are
// tx-level / state-dependent and live in the executor.
Result<void> ValidateScheduledTransfer(const ScheduledTransferBody& body, bool any_token_id = false);

}  // namespace schedule_rules
}  // namespace transaction
}  // namespace zoobc
