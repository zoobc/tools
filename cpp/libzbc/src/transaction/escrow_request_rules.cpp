// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/transaction/escrow_request_rules.cpp: only what the tools call, unchanged.
#include "zoobc/transaction/escrow_request_rules.h"


#include "zoobc/common/constants.h"

namespace zoobc {

namespace transaction {

std::vector<uint8_t> EncodeDeclineEscrowRequestBody(const DeclineEscrowRequestBody& b) {
    std::vector<uint8_t> out;
    uint64_t id = static_cast<uint64_t>(b.request_id);
    for (int i = 0; i < 8; i++) out.push_back(static_cast<uint8_t>((id >> (8 * i)) & 0xff));
    const uint16_t n = static_cast<uint16_t>(b.reason.size() > 0xffff ? 0xffff : b.reason.size());
    out.push_back(static_cast<uint8_t>(n & 0xff));
    out.push_back(static_cast<uint8_t>(n >> 8));
    out.insert(out.end(), b.reason.begin(), b.reason.begin() + n);
    if (b.target == DeclineTarget::Escrow) out.push_back(static_cast<uint8_t>(DeclineTarget::Escrow));
    return out;
}

Result<DeclineEscrowRequestBody> ParseDeclineEscrowRequestBody(const std::vector<uint8_t>& bytes) {
    auto bad = [](const std::string& why) {
        return Error{ErrorCode::ValidationError, "DeclineEscrowRequest: " + why};
    };
    if (bytes.size() < 10) return bad("body too short");
    DeclineEscrowRequestBody b;
    uint64_t id = 0;
    for (int i = 0; i < 8; i++) id |= static_cast<uint64_t>(bytes[i]) << (8 * i);
    b.request_id = static_cast<int64_t>(id);
    const size_t n = static_cast<size_t>(bytes[8]) | (static_cast<size_t>(bytes[9]) << 8);
    // Absent trailing byte = a request; one trailing byte = the target, and only Escrow (1) may be
    // written there (a written 0 would be a second encoding of a request decline).
    if (bytes.size() == 10 + n + 1) {
        if (bytes[10 + n] != static_cast<uint8_t>(DeclineTarget::Escrow)) return bad("unknown decline target");
        b.target = DeclineTarget::Escrow;
    } else if (bytes.size() != 10 + n) {
        return bad("reason length does not match the body");
    }
    if (n > constants::ESCROW_REQUEST_DECLINE_REASON_MAX)
        return bad("the reason is longer than " + std::to_string(constants::ESCROW_REQUEST_DECLINE_REASON_MAX) + " bytes");
    b.reason.assign(bytes.begin() + 10, bytes.begin() + 10 + n);
    if (b.reason.find('\0') != std::string::npos) return bad("the reason contains a NUL byte");
    if (b.request_id == 0) return bad(b.target == DeclineTarget::Escrow ? "escrow id is 0" : "request_id is 0");
    return b;
}

}  // namespace transaction

}  // namespace zoobc
