// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// <network> <chain_id> <test|main>. Written by the node's scripts/publish-tools-cpp.sh.
#pragma once
static const char* const kZbcNetworkKinds[][3] = {
    {"devnet", "zoobc-dev", "test"},
    {"testnet", "zoobc-test", "test"},
    {"mainnet", "zoobc-main", "main"},
    {"local", "zoobc-local", "test"},
    {nullptr, nullptr, nullptr}
};
