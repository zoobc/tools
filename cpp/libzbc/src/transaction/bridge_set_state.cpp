// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/transaction/bridge_set_state.cpp: only what the tools call, unchanged.
#include "zoobc/transaction/bridge_set_state.h"

#include <algorithm>
#include <atomic>
#include <map>
#include <optional>
#include <set>
#include <tuple>

#include "zoobc/transaction/bridge_coin_vote.h"
#include "zoobc/transaction/bridge_v2.h"

namespace zoobc {

namespace transaction {

namespace bridge_set_state {

namespace {

namespace bv2 = bridge_v2;

}  // namespace

namespace {

// The id-and-rule questions, with the rule states given (the *At forms ask the rule clock).
bool IsOpeningWith(const std::string& event_id, const std::function<bool(const char*)>& active) {
    return event_id.rfind(bv2::kOpeningPrefix, 0) == 0 && active("bridge_opens_by_vote");
}

bool IsGuardianNamingWith(const std::string& event_id, const std::function<bool(const char*)>& active) {
    return event_id.rfind(bv2::kGuardianPrefix, 0) == 0 && active(kGuardianRule);
}

}  // namespace

bool IsAuthorityNamingWith(const std::string& event_id, const std::function<bool(const char*)>& active) {
    return IsOpeningWith(event_id, active) || IsGuardianNamingWith(event_id, active);
}

bool RoutedWith(const std::string& event_id, const std::function<bool(const char*)>& active) {
    if (event_id.rfind(bv2::kDeclarationPrefix, 0) == 0) return active("bridge_declaring_nodes");
    if (event_id.rfind(bv2::kReleasePartPrefix, 0) == 0) return active("bridge_payout_parts");
    if (event_id.rfind(bv2::kSetPartPrefix, 0) == 0) return active(kHandoverRule);
    if (IsGuardianNamingWith(event_id, active)) return true;
    if (bridge_coin_vote::IsCoinVote(event_id)) return bridge_coin_vote::RoutedWith(event_id, active);   // rule bridge_coin_listed_by_vote
    return IsOpeningWith(event_id, active);
}

}  // namespace bridge_set_state

}  // namespace transaction

}  // namespace zoobc
