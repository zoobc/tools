// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/transaction/longevity_rules.cpp: only what the tools call, unchanged.
#include "zoobc/transaction/longevity_rules.h"


#include "zoobc/common/constants.h"
#include "zoobc/util/transaction_util.h"

namespace zoobc {

namespace transaction {

namespace longevity_rules {

namespace {

int64_t rdI64(const std::vector<uint8_t>& b, size_t o) {
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) v |= static_cast<uint64_t>(b[o + i]) << (8 * i);
    return static_cast<int64_t>(v);
}

uint32_t rdU32(const std::vector<uint8_t>& b, size_t o) {
    uint32_t v = 0;
    for (int i = 0; i < 4; i++) v |= static_cast<uint32_t>(b[o + i]) << (8 * i);
    return v;
}

}  // namespace

bool ParseFundBody(const std::vector<uint8_t>& b, bool stated_rule_active, FundBody& out) {
    if (b.size() != (stated_rule_active ? kStatedBodySize : kLegacyBodySize)) return false;
    out = FundBody{};
    out.target = rdI64(b, 0);
    out.amount = rdI64(b, 8);
    if (stated_rule_active) {
        out.stated = true;
        out.target_height = rdU32(b, 16);
        out.target_bytes = rdI64(b, 20);
    }
    return true;
}

}  // namespace longevity_rules

}  // namespace transaction

}  // namespace zoobc
