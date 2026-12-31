// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/transaction/bridge_coin_vote.cpp: only what the tools call, unchanged.
#include "zoobc/transaction/bridge_coin_vote.h"

#include <algorithm>
#include <map>
#include <set>

#include "zoobc/transaction/bridge_v2.h"

namespace zoobc {

namespace transaction {

namespace bridge_coin_vote {

namespace {

namespace bv2 = bridge_v2;

}  // namespace

bool IsCoinVote(const std::string& event_id) { return event_id.rfind(bv2::kCoinVotePrefix, 0) == 0; }

bool RoutedWith(const std::string& event_id, const std::function<bool(const char* rule)>& active) {
    return IsCoinVote(event_id) && active(kRule);
}

}  // namespace bridge_coin_vote

}  // namespace transaction

}  // namespace zoobc
