// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once

// The timestamped cancel of a pending transaction (DELETE /api/v1/transactions/pending/<hash>, body
// {"signature": ..., "timestamp": ...}): the sender's key signs
//   SHA3-256("ZBC-CANCEL-v2" || genesis hash (32 bytes) || transaction hash (32 bytes) || the signing time, unix seconds
//   as 8 bytes little-endian)
// the way its account type signs a transaction digest. The time binds the cancel, so one seen once cannot be replayed
// against the same transaction pooled again; the node takes it within five minutes of its clock. One function for the
// node's route and for the tools that sign it.

#include <cstdint>
#include <vector>

#include "zoobc/common/result.h"
#include "zoobc/crypto/hash.h"

namespace zoobc {
namespace util {

inline Result<std::vector<uint8_t>> CancelPendingDigestAt(const std::vector<uint8_t>& transaction_hash,
                                                          const std::vector<uint8_t>& genesis_hash, int64_t unix_seconds) {
    if (genesis_hash.size() != 32)
        return Error{ErrorCode::InvalidArgument, "the cancel digest needs the chain's 32-byte genesis hash"};
    if (transaction_hash.size() != 32)
        return Error{ErrorCode::InvalidArgument, "the cancel digest needs a 32-byte transaction hash"};
    static const char kTag[] = "ZBC-CANCEL-v2";
    std::vector<uint8_t> pre(kTag, kTag + sizeof(kTag) - 1);
    pre.insert(pre.end(), genesis_hash.begin(), genesis_hash.end());
    pre.insert(pre.end(), transaction_hash.begin(), transaction_hash.end());
    for (int i = 0; i < 8; ++i) pre.push_back(static_cast<uint8_t>((static_cast<uint64_t>(unix_seconds) >> (8 * i)) & 0xff));
    return crypto::Hash::SHA3_256(pre);
}

}  // namespace util
}  // namespace zoobc
