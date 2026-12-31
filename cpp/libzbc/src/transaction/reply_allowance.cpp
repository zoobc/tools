// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/transaction/reply_allowance.cpp: only what the tools call, unchanged.
#include "zoobc/transaction/reply_allowance.h"


#include "zoobc/common/constants.h"

namespace zoobc {

namespace transaction {

namespace reply_allowance {

namespace {

void wrLE(std::vector<uint8_t>& b, uint64_t v, int n) {
    for (int i = 0; i < n; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

}  // namespace

std::vector<uint8_t> EncodeOffer(const OfferBody& body) {
    std::vector<uint8_t> b;
    wrLE(b, static_cast<uint64_t>(body.amount), 8);
    wrLE(b, body.replies, 2);
    wrLE(b, body.lifetime_blocks, 4);
    return b;
}

std::vector<uint8_t> EncodeReply(int64_t offer_tx_id) {
    std::vector<uint8_t> b;
    wrLE(b, static_cast<uint64_t>(offer_tx_id), 8);
    return b;
}

}  // namespace reply_allowance

}  // namespace transaction

}  // namespace zoobc
