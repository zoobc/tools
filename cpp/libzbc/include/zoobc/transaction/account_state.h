// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// The two stateless functions of the ZooBC node's AccountState that the tools need: the canonical account key (a bare
// 32-byte ZBC key becomes the typed 36-byte form) and the check of an address's type and length. Same code as the node.
#pragma once

#include <cstdint>
#include <vector>

#include "zoobc/common/result.h"

namespace zoobc {
namespace transaction {

class AccountState {
public:
    struct BridgeCoin;   // named by a declaration in bridge_coin_vote.h; the tools never use it
    static std::vector<uint8_t> CanonicalAccountKey(const std::vector<uint8_t>& account_address);
    static Result<void> ValidateAccountAddressBytes(const std::vector<uint8_t>& account_address, uint32_t at_height);
};

}  // namespace transaction
}  // namespace zoobc
