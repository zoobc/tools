// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// The chains the tools know, by name and genesis hash. Written by the node's scripts/publish-tools-cpp.sh.
#pragma once
#define ZBC_KNOWN_CHAINS_TABLE 1
static const char* const kZbcBuiltInChains[][2] = {
    {"devnet", "99c22acf264d5c5a1b3a236a7f97cc0fce982476560da8ae728e02811ad2d7c0"},
    {"testnet", "0a1a343ae663d0bff54c958330160199983e62be8a8e9f1c01e3406d0829a496"},
    {nullptr, nullptr}
};
