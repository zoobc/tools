// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/transaction/escrow_trigger.cpp: only what the tools call, unchanged.
#include "zoobc/transaction/escrow_trigger.h"

#include <algorithm>
#include <functional>

#include "zoobc/common/constants.h"
#include "zoobc/transaction/account_state.h"

namespace zoobc {

namespace transaction {

namespace escrow_trigger {

namespace {

uint64_t rdLE(const std::vector<uint8_t>& b, size_t at, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; ++i) v |= static_cast<uint64_t>(b[at + i]) << (8 * i);
    return v;
}

void wrLE(std::vector<uint8_t>& b, uint64_t v, int n) {
    for (int i = 0; i < n; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

Error refused(const std::string& why) { return Error{ErrorCode::ValidationError, "ApproveEscrowWhen: " + why}; }

bool printable(const std::string& s) {
    for (unsigned char c : s)
        if (c < 0x20 || c > 0x7e) return false;
    return true;
}

// A reader of the body that refuses running past its end.
struct Reader {
    const std::vector<uint8_t>& b;
    size_t p = 0;
    bool ok = true;
    uint64_t le(int n) {
        if (!ok || p + static_cast<size_t>(n) > b.size()) { ok = false; return 0; }
        const uint64_t v = rdLE(b, p, n);
        p += static_cast<size_t>(n);
        return v;
    }
    std::vector<uint8_t> bytes(size_t n) {
        if (!ok || p + n > b.size()) { ok = false; return {}; }
        std::vector<uint8_t> out(b.begin() + static_cast<long>(p), b.begin() + static_cast<long>(p + n));
        p += n;
        return out;
    }
};

// An address in the body: 1 to kMaxAddressBytes bytes of a valid account address (`empty_ok`: length 0 allowed).
bool readAddress(Reader& rd, std::vector<uint8_t>& out, bool empty_ok, const char* what, std::string& why, uint32_t at_height) {
    const size_t n = static_cast<size_t>(rd.le(1));
    if (!rd.ok) { why = std::string("the body ends inside ") + what; return false; }
    if (n == 0) {
        if (empty_ok) { out.clear(); return true; }
        why = std::string(what) + " is an account address (1 to " + std::to_string(kMaxAddressBytes) + " bytes)";
        return false;
    }
    if (n > kMaxAddressBytes) { why = std::string(what) + " is at most " + std::to_string(kMaxAddressBytes) + " bytes"; return false; }
    out = rd.bytes(n);
    if (!rd.ok) { why = std::string("the body ends inside ") + what; return false; }
    if (AccountState::ValidateAccountAddressBytes(out, at_height).IsErr()) { why = std::string(what) + " is not an account address"; return false; }
    out = AccountState::CanonicalAccountKey(out);
    return true;
}

}  // namespace

int64_t IdOfHash(const std::vector<uint8_t>& hash) {
    if (hash.size() < 8) return 0;
    return static_cast<int64_t>(rdLE(hash, 0, 8));
}

Result<Body> Parse(const std::vector<uint8_t>& b, uint32_t at_height) {
    Reader rd{b};
    Body out;
    out.escrow_hash = rd.bytes(kHashBytes);
    out.until_height = static_cast<uint32_t>(rd.le(4));
    const uint8_t fact = static_cast<uint8_t>(rd.le(1));
    if (!rd.ok) return refused("the body is escrow_hash (32 bytes) | until_height (4) | fact (1) | the fact's fields");
    out.escrow_id = IdOfHash(out.escrow_hash);
    if (out.until_height == 0) return refused("until_height is the last block the trigger waits in, above 0");
    std::string why;
    switch (fact) {
        case 1:
            out.fact = Fact::Height;
            out.height = static_cast<uint32_t>(rd.le(4));
            if (!rd.ok) return refused("fact 1 (a height) carries height (4 bytes)");
            if (out.height == 0) return refused("fact 1 names a height above 0");
            break;
        case 2: {
            out.fact = Fact::Event;
            const size_t idn = static_cast<size_t>(rd.le(1));
            auto id = rd.bytes(idn);
            const size_t vn = static_cast<size_t>(rd.le(1));
            auto value = rd.bytes(vn);
            if (!rd.ok) return refused("fact 2 (an event) carries id_len (1) | id | value_len (1) | value");
            if (idn == 0 || idn > kMaxEventIdBytes) return refused("fact 2: the event id is 1 to " + std::to_string(kMaxEventIdBytes) + " bytes");
            if (vn > kMaxValueBytes) return refused("fact 2: the value is at most " + std::to_string(kMaxValueBytes) + " bytes");
            out.event_id.assign(id.begin(), id.end());
            out.event_value.assign(value.begin(), value.end());
            if (!printable(out.event_id) || !printable(out.event_value))
                return refused("fact 2: the event id and the value are printable ASCII (0x20-0x7e)");
            break;
        }
        case 3:
            out.fact = Fact::App;
            out.app_id = static_cast<int64_t>(rd.le(8));
            if (!rd.ok) return refused("fact 3 (an app) carries app_id (8) | winner_len (1) | winner");
            if (!readAddress(rd, out.winner, true, "fact 3: the winner", why, at_height)) return refused(why);
            break;
        case 4:
            out.fact = Fact::Payment;
            out.token_id = static_cast<int64_t>(rd.le(8));
            out.min_amount = static_cast<int64_t>(rd.le(8));
            if (!rd.ok) return refused("fact 4 (a payment) carries token_id (8) | min_amount (8) | from_len (1) | from | to_len (1) | to");
            if (out.min_amount <= 0) return refused("fact 4: the payment's least amount is above 0");
            if (!readAddress(rd, out.from, false, "fact 4: the payer", why, at_height)) return refused(why);
            if (!readAddress(rd, out.to, false, "fact 4: the payee", why, at_height)) return refused(why);
            break;
        case 5:
            out.fact = Fact::Escrow;
            out.other_hash = rd.bytes(kHashBytes);
            if (!rd.ok) return refused("fact 5 (another escrow) carries that escrow's transaction hash (32 bytes)");
            out.other_id = IdOfHash(out.other_hash);
            if (out.other_hash == out.escrow_hash) return refused("fact 5 names another escrow, not this one");
            break;
        default:
            return refused("the fact is 1 (a height), 2 (an event), 3 (an app), 4 (a payment) or 5 (another escrow), not " + std::to_string(fact));
    }
    if (rd.p != b.size()) return refused("the body is exactly its fields: " + std::to_string(b.size() - rd.p) + " bytes too many");
    return out;
}

std::vector<uint8_t> Encode(const Body& body) {
    std::vector<uint8_t> b(body.escrow_hash.begin(), body.escrow_hash.end());
    wrLE(b, body.until_height, 4);
    b.push_back(static_cast<uint8_t>(body.fact));
    auto addr = [&](const std::vector<uint8_t>& a) { b.push_back(static_cast<uint8_t>(a.size())); b.insert(b.end(), a.begin(), a.end()); };
    switch (body.fact) {
        case Fact::Height: wrLE(b, body.height, 4); break;
        case Fact::Event:
            b.push_back(static_cast<uint8_t>(body.event_id.size())); b.insert(b.end(), body.event_id.begin(), body.event_id.end());
            b.push_back(static_cast<uint8_t>(body.event_value.size())); b.insert(b.end(), body.event_value.begin(), body.event_value.end());
            break;
        case Fact::App: wrLE(b, static_cast<uint64_t>(body.app_id), 8); addr(body.winner); break;
        case Fact::Payment:
            wrLE(b, static_cast<uint64_t>(body.token_id), 8); wrLE(b, static_cast<uint64_t>(body.min_amount), 8);
            addr(body.from); addr(body.to);
            break;
        case Fact::Escrow: b.insert(b.end(), body.other_hash.begin(), body.other_hash.end()); break;
    }
    return b;
}

}  // namespace escrow_trigger

}  // namespace transaction

}  // namespace zoobc
