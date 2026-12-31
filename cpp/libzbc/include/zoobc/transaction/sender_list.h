// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's include/zoobc/transaction/sender_list.h: only what the tools call, unchanged.
#pragma once

#include <cstddef>
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "zoobc/common/chain_identity.h"
#include "zoobc/common/result.h"
#include "zoobc/common/types.h"
#include "zoobc/crypto/hash.h"
#include "zoobc/transaction/account_state.h"
#include "zoobc/util/transaction_util.h"

namespace zoobc {

namespace transaction {

namespace sender_list {

using Bytes = std::vector<uint8_t>;

constexpr const char* kTag = "ZBC-SENDERS-1";             // 13 ASCII bytes, no terminator

constexpr const char* kModeProperty = "senders:mode";

constexpr const char* kAcceptPrefix = "senders:accept:";

constexpr const char* kRefusePrefix = "senders:refuse:";

constexpr const char* kModeAccept = "accept";

constexpr const char* kModeRefuse = "refuse";

constexpr size_t kEntryHexLength = 64;

enum class List : uint8_t { Accept, Refuse };

inline const char* ListPrefix(List l) { return l == List::Accept ? kAcceptPrefix : kRefusePrefix; }

// entry(H, S) for the chain whose genesis hash is `genesis`. Both accounts canonical (CanonicalAccountKey). An error when the
// genesis hash is not known (a node that has not learned it cannot judge) or an account is longer than a length byte holds.
inline Result<Bytes> Entry(const Bytes& genesis, const Bytes& holder, const Bytes& sender) {
    if (genesis.size() != 32) return Error{ErrorCode::Internal, "sender list: the chain's genesis hash is not known"};
    if (holder.empty() || sender.empty() || holder.size() > 255 || sender.size() > 255)
        return Error{ErrorCode::InvalidArgument, "sender list: an account of 1 to 255 bytes is needed for an entry"};
    Bytes m;
    m.reserve(13 + 32 + 2 + holder.size() + sender.size());
    const std::string tag = kTag;
    m.insert(m.end(), tag.begin(), tag.end());
    m.insert(m.end(), genesis.begin(), genesis.end());
    m.push_back(static_cast<uint8_t>(holder.size()));
    m.insert(m.end(), holder.begin(), holder.end());
    m.push_back(static_cast<uint8_t>(sender.size()));
    m.insert(m.end(), sender.begin(), sender.end());
    return crypto::Hash::SHA3_256(m);
}

// The same for this process's chain (chain::Identity).
inline Result<Bytes> Entry(const Bytes& holder, const Bytes& sender) {
    return Entry(chain::Identity::GenesisHash(), holder, sender);
}

inline std::string Hex(const Bytes& b) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(b.size() * 2);
    for (uint8_t c : b) { s += d[c >> 4]; s += d[c & 15]; }
    return s;
}

inline std::string EntryProperty(List l, const Bytes& entry) { return std::string(ListPrefix(l)) + Hex(entry); }

}  // namespace sender_list

}  // namespace transaction

}  // namespace zoobc
