// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Rule release_names_its_wait (bundle 607, owner D183): a RegisterRelease may say how long its rules wait after it.
// The body under the rule:
//   version_len (u32 LE) | version | manifest_hash (32) | release_address | [activation_wait (u32 LE)]
// where release_address is its type (4 bytes) and that type's key length (TransactionUtil::GetAccountPublicKeyLength, as
// a transaction's sender is read), and activation_wait, when present, is 1..RELEASE_WAIT_MAX_BLOCKS. Absent: the chain's
// floor. Before the rule the whole tail after manifest_hash is the address, as it always was. The floor of a bundle from
// 608 on reads the stored wait (consensus/registry_floor.h); one below the chain's floor is raised to it there.
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "zoobc/common/constants.h"
#include "zoobc/util/transaction_util.h"

namespace zoobc::transaction::release_wait {

constexpr const char* kRule = "release_names_its_wait";

// Splits the bytes after manifest_hash (from `at` to the end) into the address and the wait under the rule. False with
// `why` when they are neither an address of its type's length nor that and four bytes, or when the wait is 0 or above
// RELEASE_WAIT_MAX_BLOCKS. `wait` is 0 when absent.
inline bool SplitTail(const std::vector<uint8_t>& b, size_t at, std::vector<uint8_t>& address, uint32_t& wait, std::string& why) {
    wait = 0;
    if (at + util::TransactionUtil::ACCOUNT_TYPE_SIZE > b.size()) { why = "RegisterRelease: release_address truncated"; return false; }
    const int32_t type = static_cast<int32_t>(static_cast<uint32_t>(b[at]) | (static_cast<uint32_t>(b[at + 1]) << 8) |
                                              (static_cast<uint32_t>(b[at + 2]) << 16) | (static_cast<uint32_t>(b[at + 3]) << 24));
    const size_t len = util::TransactionUtil::ACCOUNT_TYPE_SIZE + util::TransactionUtil::GetAccountPublicKeyLength(type);
    const size_t tail = b.size() - at;
    if (tail != len && tail != len + 4) {
        why = "RegisterRelease: after manifest_hash come the release_address (" + std::to_string(len) +
              " bytes for its type) and nothing, or it and a 4-byte activation_wait; the body has " + std::to_string(tail);
        return false;
    }
    address.assign(b.begin() + static_cast<std::ptrdiff_t>(at), b.begin() + static_cast<std::ptrdiff_t>(at + len));
    if (tail == len) return true;
    const size_t o = at + len;
    wait = static_cast<uint32_t>(b[o]) | (static_cast<uint32_t>(b[o + 1]) << 8) | (static_cast<uint32_t>(b[o + 2]) << 16) |
           (static_cast<uint32_t>(b[o + 3]) << 24);
    if (wait == 0 || wait > constants::RELEASE_WAIT_MAX_BLOCKS) {
        why = "RegisterRelease: activation_wait " + std::to_string(wait) + " is outside 1.." +
              std::to_string(constants::RELEASE_WAIT_MAX_BLOCKS) + " (leave it out for the chain's floor)";
        return false;
    }
    return true;
}

// The bytes of a wait, appended after the address by the tools that build the body.
inline void AppendWait(std::vector<uint8_t>& body, uint32_t wait) {
    for (int i = 0; i < 4; i++) body.push_back(static_cast<uint8_t>(wait >> (8 * i)));
}

// "rules switch on N blocks (about T) after this registration", the line the admin page and the signing device show.
inline std::string SwitchLine(uint32_t wait_blocks) {
    const uint64_t minutes = static_cast<uint64_t>(wait_blocks) * 15 / 60;
    std::string t = minutes < 120 ? std::to_string(minutes) + " minutes"
                    : minutes < 48 * 60 ? std::to_string((minutes + 30) / 60) + " hours"
                    : std::to_string((minutes + 720) / 1440) + " days";
    return "rules switch on " + std::to_string(wait_blocks) + " blocks (about " + t + " at 15 s) after this registration";
}

}  // namespace zoobc::transaction::release_wait
