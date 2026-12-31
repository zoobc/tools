// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// A node's own account (release 0.7.2): address type 17, its payload the hash of the node key. The node sends its duties
// from it (IsDutyType) and nothing else: it holds no coins, no transaction can name it as a recipient, an approver or a
// party, and its signature is the node's typed signature of the transaction's digest under kDutyDomain.
// It is not the owner's account (NodeRegistration::account_address), whose key is never on the node.
#include <cstdint>
#include <vector>

#include "zoobc/crypto/node_key.h"

namespace zoobc::model {

inline constexpr int32_t kNodeAccountType = 17;
inline constexpr crypto::SignDomain kDutyDomain{"ZBC-DUTY-V1"};          // a duty, by the node account that sends it

// 17 (4 bytes, little-endian) ‖ key hash. Empty for anything but a 32-byte key hash.
inline std::vector<uint8_t> NodeAccount(const std::vector<uint8_t>& key_hash) {
    if (key_hash.size() != 32) return {};
    std::vector<uint8_t> a = {static_cast<uint8_t>(kNodeAccountType), 0, 0, 0};
    a.insert(a.end(), key_hash.begin(), key_hash.end());
    return a;
}
// Any address of type 17, of whatever length.
inline bool HasNodeAccountType(const std::vector<uint8_t>& a) {
    return a.size() >= 4 && a[0] == static_cast<uint8_t>(kNodeAccountType) && a[1] == 0 && a[2] == 0 && a[3] == 0;
}
// The key hash of a node's account; empty for any other account.
inline std::vector<uint8_t> KeyHashOfNodeAccount(const std::vector<uint8_t>& a) {
    if (a.size() != 36 || !HasNodeAccountType(a)) return {};
    return std::vector<uint8_t>(a.begin() + 4, a.end());
}

}  // namespace zoobc::model
