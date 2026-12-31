// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "zoobc/transaction/schedule_rules.h"

#include "zoobc/common/constants.h"
#include "zoobc/util/safe_math.h"

namespace zoobc {
namespace transaction {
namespace schedule_rules {

bool ParseScheduledTransfer(const std::vector<uint8_t>& b, ScheduledTransferBody& o) {
    if (b.size() < 8 + 8 + 8 + 4 + 8 + 1 + 1 + 8 + 1) return false;
    size_t p = 0;
    auto rd64 = [&]() {
        int64_t v = 0;
        for (int i = 0; i < 8; ++i) v |= (int64_t)b[p + i] << (8 * i);
        p += 8;
        return v;
    };
    auto rd32 = [&]() {
        int32_t v = 0;
        for (int i = 0; i < 4; ++i) v |= (int32_t)b[p + i] << (8 * i);
        p += 4;
        return v;
    };
    o.token_id = rd64();
    o.per_fire_amount = rd64();
    o.interval_seconds = rd64();
    o.remaining_fires = rd32();
    o.cliff_seconds = rd64();
    o.funding_mode = b[p++];
    o.cancel_policy = b[p++];
    o.end_time = rd64();
    o.reserved = b[p++];
    return true;
}

Result<void> ValidateScheduledTransfer(const ScheduledTransferBody& b, bool any_token_id) {
    if (b.per_fire_amount <= 0)
        return Error{ErrorCode::ValidationError, "per_fire_amount must be positive"};
    if (b.remaining_fires < 1 || b.remaining_fires > constants::SCHEDULE_MAX_FIRES)
        return Error{ErrorCode::ValidationError, "remaining_fires out of range"};
    if (b.remaining_fires > 1 && b.interval_seconds <= 0)
        return Error{ErrorCode::ValidationError, "interval required for recurring"};
    if (b.cliff_seconds < 0 || b.end_time < 0 || b.interval_seconds < 0)
        return Error{ErrorCode::ValidationError, "negative time"};
    // Bound every time field: fire_time arithmetic (current_block_timestamp_ + cliff_seconds at
    // create, += interval_seconds on every re-arm — see ExecuteScheduledTransfer / FireDueSchedules)
    // must not be handed a value that pushes it toward int64 overflow.
    if (b.cliff_seconds > constants::SCHEDULE_MAX_SECONDS ||
        b.interval_seconds > constants::SCHEDULE_MAX_SECONDS ||
        b.end_time > constants::SCHEDULE_MAX_SECONDS)
        return Error{ErrorCode::ValidationError, "time field exceeds SCHEDULE_MAX_SECONDS"};
    if (b.funding_mode != 0 && b.funding_mode != 1)
        return Error{ErrorCode::ValidationError, "bad funding_mode"};
    if (b.cancel_policy != 0 && b.cancel_policy != 1)
        return Error{ErrorCode::ValidationError, "bad cancel_policy"};
    // A token's id is its creating transaction's id read as a signed number, negative about half the time. Below rule
    // schedule_any_token_id every negative id is refused, so about half of all tokens could not be scheduled; from it a
    // negative id names a token as a positive one does (0 is ZBC).
    if (b.token_id < 0 && !any_token_id)
        return Error{ErrorCode::ValidationError, "ScheduledTransfer: token " + std::to_string(b.token_id) +
                     " cannot be scheduled: its id is negative, and a scheduled transfer takes ZBC (token 0) or a token whose id is positive"};
    // Forward-compat (spec §4): reserved must be exactly 0 today so a future version can give it
    // meaning without silently accepting an old-but-different body under the same tx type.
    if (b.reserved != 0)
        return Error{ErrorCode::ValidationError, "reserved byte must be 0"};
    int64_t total;
    if (!util::CheckedMulInt64(b.per_fire_amount, b.remaining_fires, total))
        return Error{ErrorCode::ValidationError, "per*count overflow"};
    return Result<void>();
}

}  // namespace schedule_rules
}  // namespace transaction
}  // namespace zoobc
