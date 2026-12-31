// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/transaction/voucher.cpp: only what the tools call, unchanged.
#include "zoobc/transaction/voucher.h"

#include <set>
#include <sodium.h>

#include "zoobc/common/constants.h"

namespace zoobc {

namespace transaction {

namespace voucher {

namespace {

void wrLE(std::vector<uint8_t>& b, uint64_t v, int n) {
    for (int i = 0; i < n; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

}  // namespace

std::vector<uint8_t> EncodeCreate(const CreateBody& body) {
    std::vector<uint8_t> b;
    wrLE(b, body.lifetime_blocks, 4);
    wrLE(b, body.entries.size(), 2);
    if (body.token_id != 0) wrLE(b, static_cast<uint64_t>(body.token_id), 8);
    for (const auto& e : body.entries) {
        b.insert(b.end(), e.claim_key.begin(), e.claim_key.end());
        wrLE(b, static_cast<uint64_t>(e.amount), 8);
    }
    return b;
}

std::vector<uint8_t> EncodeClaim(int64_t create_tx_id) {
    std::vector<uint8_t> b;
    wrLE(b, static_cast<uint64_t>(create_tx_id), 8);
    return b;
}

std::vector<uint8_t> EncodeExtend(const ExtendBody& body) {
    std::vector<uint8_t> b;
    wrLE(b, static_cast<uint64_t>(body.create_tx_id), 8);
    b.insert(b.end(), body.claim_key.begin(), body.claim_key.end());
    wrLE(b, body.extra_blocks, 4);
    return b;
}

}  // namespace voucher

}  // namespace transaction

}  // namespace zoobc
