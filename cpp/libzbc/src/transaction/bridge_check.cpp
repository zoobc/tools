// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/transaction/bridge_check.cpp: only what the tools call, unchanged.
#include "zoobc/transaction/bridge_check.h"

#include <algorithm>
#include <limits>

#include "zoobc/transaction/bridge_v2.h"

namespace zoobc {

namespace transaction {

namespace bridge_check {

bool IsCheckEvent(const std::string& event_id) { return event_id.rfind(kPrefix, 0) == 0; }

bool RoutedWith(const std::string& event_id, const std::function<bool(const char*)>& active) {
    return IsCheckEvent(event_id) && active(kRule);
}

}  // namespace bridge_check

}  // namespace transaction

}  // namespace zoobc
