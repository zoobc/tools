// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#ifndef ZOOBC_UTIL_SAFE_MATH_H
#define ZOOBC_UTIL_SAFE_MATH_H

#include <cstdint>
#include <climits>

namespace zoobc {
namespace util {

/**
 * Checked signed 64-bit addition.
 *
 * Returns true and writes the sum to `out` when a + b fits in int64_t;
 * returns false on overflow/underflow (in which case `out` is left
 * unspecified and must not be used).
 *
 * Used for monetary math (amount + fee + commission). Without it, an
 * attacker-supplied amount near INT64_MAX wraps the total to a negative
 * value that slips past "spendable_balance < required" balance checks,
 * enabling balance bypass / token creation.
 */
inline bool CheckedAddInt64(int64_t a, int64_t b, int64_t& out) {
    return !__builtin_add_overflow(a, b, &out);
}

/**
 * Checked signed 64-bit multiplication.
 *
 * Returns true and writes the product to `out` when a * b fits in int64_t;
 * returns false on overflow (in which case `out` is left unspecified and
 * must not be used).
 *
 * Used for scheduled-transfer totals (per_fire_amount * remaining_fires):
 * without this, an attacker-supplied per_fire_amount near INT64_MAX combined
 * with a small fire count wraps the total, which could slip past downstream
 * funding-mode balance checks.
 */
inline bool CheckedMulInt64(int64_t a, int64_t b, int64_t& out) {
    return !__builtin_mul_overflow(a, b, &out);
}

/**
 * ceil(a * b / c) for non-negative a, b and positive c, exact in 128 bits, saturating at INT64_MAX;
 * 0 when c is 0.
 *
 * Every computed charge rounds UP (owner decision, call 6 of 2026-10-26): once the prices can be voted
 * down to one atomic unit (FP5), a charge rounded down is free — a byte kept at one unit per MiB, a
 * market's rent at a one-unit creation cost, the action fee at a one-unit fee scale. A positive charge
 * rounded up is never below one unit.
 */
inline int64_t MulDivCeil(uint64_t a, uint64_t b, uint64_t c) {
    if (c == 0) return 0;
    const unsigned __int128 p = static_cast<unsigned __int128>(a) * b;
    const unsigned __int128 q = p / c + (p % c != 0 ? 1 : 0);
    return q > static_cast<unsigned __int128>(INT64_MAX) ? INT64_MAX : static_cast<int64_t>(q);
}

// What `wanted` is above `held` (0 when it is not above it): the raise of a node's lock. `wanted` is the sender's number and
// may be any int64, `held` is never negative: compared before it is subtracted, so the difference always fits.
inline int64_t RaiseOver(int64_t wanted, int64_t held) {
    return wanted > held ? wanted - held : 0;
}

}  // namespace util
}  // namespace zoobc

#endif  // ZOOBC_UTIL_SAFE_MATH_H
