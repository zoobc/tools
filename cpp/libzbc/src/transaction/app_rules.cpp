// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/transaction/app_rules.cpp: only what the tools call, unchanged.
#include "zoobc/transaction/app_rules.h"

#include <algorithm>
#include <functional>

#include "zoobc/util/transaction_util.h"

namespace zoobc {

namespace transaction {

namespace app_rules {

namespace {

uint16_t rd_u16(const std::vector<uint8_t>& b, size_t& p) {
    uint16_t v = static_cast<uint16_t>(b[p]) | (static_cast<uint16_t>(b[p + 1]) << 8);
    p += 2;
    return v;
}

int64_t rd_u64(const std::vector<uint8_t>& b, size_t& p) {
    int64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= static_cast<int64_t>(b[p + i]) << (8 * i);
    p += 8;
    return v;
}

}  // namespace

bool ParseCreateAppBody(const std::vector<uint8_t>& b, model::CreateAppTransactionBody& o) {
    if (b.size() < 20) return false;
    size_t p = 0;
    o.app_type = b[p++];
    o.stake_token_id = rd_u64(b, p);
    o.stake_amount = rd_u64(b, p);
    o.seats = b[p++];
    uint16_t plen = rd_u16(b, p);
    if (b.size() < p + plen) return false;
    o.params.assign(b.begin() + p, b.begin() + p + plen);
    p += plen;
    // Optional trailing fields, disambiguated by how many bytes remain after params:
    //   0 => none; 1 => channel only; else a u32 LE length + the opponent (0.6.0), then an optional channel.
    //
    // The channel byte MUST be read here. This parser feeds the mempool validator while the executor
    // used its own copy that did read it, so the two disagreed about a field that ValidateCreateApp-
    // Stateless rejects on: a CreateApp with channel=1 and seats!=2 parsed as channel=0 at admission
    // (check cannot fire, transaction accepted) and as channel=1 at execution (check fires, execution
    // returns an error). A transaction that passes admission and fails execution is not a rejected
    // transaction — block_service.cpp treats it as state divergence and fails the entire block.
    //
    // Both are cleared first so the result depends only on the input. Assigning them only when
    // present left whatever the caller's object happened to hold, which for an optional field means
    // one body's opponent or channel silently becoming the next one's. Today's two callers both
    // pass a fresh object and are unaffected, but "correct only if you never reuse the output" is
    // not a property a shared parser should have — it is a trap set for the next caller.
    o.opponent_address.clear();
    o.channel = 0;
    const size_t rem = b.size() - p;
    if (rem == 0) return true;
    if (rem == 1) { o.channel = b[p]; return true; }
    // 0.6.0: the opponent is a u32 LE length + its typed account, then the optional channel byte.
    if (rem < 4) return false;
    const uint32_t n = static_cast<uint32_t>(b[p]) | (static_cast<uint32_t>(b[p + 1]) << 8) |
                       (static_cast<uint32_t>(b[p + 2]) << 16) | (static_cast<uint32_t>(b[p + 3]) << 24);
    if (n < 4 || n > 255 || (rem != 4 + static_cast<size_t>(n) && rem != 5 + static_cast<size_t>(n))) return false;
    p += 4;
    o.opponent_address.assign(b.begin() + p, b.begin() + p + n);
    p += n;
    if (p < b.size()) o.channel = b[p];
    return true;
}

bool ParseAppMoveBody(const std::vector<uint8_t>& b, model::AppMoveTransactionBody& o) {
    if (b.size() < 10) return false;
    size_t p = 0;
    o.app_id = rd_u64(b, p);
    uint16_t mlen = rd_u16(b, p);
    if (b.size() < p + mlen) return false;
    o.move_bytes.assign(b.begin() + p, b.begin() + p + mlen);
    return true;
}

bool ParseAppIdBody(const std::vector<uint8_t>& b, int64_t& id) {
    if (b.size() < 8) return false;
    size_t p = 0;
    id = rd_u64(b, p);
    return true;
}

// The smallest a single move can be on the wire: seat(1) | move_len(2) | signature(64), with an
// empty move_bytes. Used to bound the declared move count against the body that actually arrived.
static constexpr size_t kMinSettleMoveBytes = 1 + 2 + 64;

// Maximum plies a single settlement may replay.
//
// One entry is one PLY (one player's single move), not a full move: the replay loop advances
// `turn = mv.next_turn` and rejects any entry whose seat is not on the clock, so seats alternate.
// So the chess record of 269 moves is 538 entries here, and checkers' ~130s is ~270. 1024 clears the
// historical chess record with ~90% headroom while bounding one settlement to 16 + 1024*67 = ~67 KiB
// and ~44 ms of verification (1024 * 43.3 us measured).
//
// This is a consensus-visible policy number, not a safety bound -- the structural check above is
// what makes the parser safe. It is set low enough that no single transaction can monopolise a
// block, and high enough that real games still settle. Games longer than this cannot settle by full
// replay at all and must fall back to the timeout path (ClaimAppTimeout); the rule-based theoretical
// ceilings (5898.5 moves under the 50-move rule = ~11797 plies, ~790 KiB) exceed even a 512 KiB
// block, so full-replay settlement cannot cover arbitrarily long games at any cap. Raising this
// later is a chain-restart change.
static constexpr uint32_t kMaxSettleMoves = 1024;

bool ParseSettleAppBody(const std::vector<uint8_t>& b, model::SettleAppTransactionBody& o) {
    size_t p = 0;
    auto need = [&](size_t n) { return p + n <= b.size(); };
    auto rd32 = [&]() { uint32_t v = 0; for (int i = 0; i < 4; i++) v |= (uint32_t)b[p + i] << (8 * i); p += 4; return v; };
    if (!need(8 + 4 + 4)) return false;
    int64_t gid = 0; for (int i = 0; i < 8; i++) gid |= (int64_t)(uint8_t)b[p + i] << (8 * i); p += 8;
    o.app_id = gid;
    o.final_seq = rd32();
    uint32_t count = rd32();
    if (o.final_seq != count) return false;                 // seq numbering must match the list length
    // `count` is 4 attacker-controlled bytes and the final_seq check above does not constrain it --
    // both fields come from the same body, so setting them equal is free. A move occupies at least
    // seat(1) + move_len(2) + signature(64) = 67 bytes, so a body this short cannot hold `count` of
    // them however it is framed. This MUST precede the reserve: reserve(0xFFFFFFFF) asks for 240 GB
    // and throws bad_alloc, and nothing on the admission path catches it.
    if (count > (b.size() - p) / kMinSettleMoveBytes) return false;
    // Policy cap on top of the structural bound. The structural bound alone still lets one
    // transaction buy a whole block's worth of verifications; this caps what a SINGLE settlement can
    // cost so a block always has room for other traffic. Enforced in the parser rather than in the
    // validator so admission and execution cannot disagree about what a valid body is -- a cap the
    // validator applied but the executor did not would be a consensus split.
    if (count > kMaxSettleMoves) return false;
    o.moves.clear(); o.moves.reserve(count);
    for (uint32_t i = 0; i < count; i++) {
        if (!need(1 + 2)) return false;
        model::SettleAppMoveEntry e;
        e.seat = b[p++];
        uint16_t mlen = (uint16_t)b[p] | ((uint16_t)b[p + 1] << 8); p += 2;
        if (!need((size_t)mlen + 64)) return false;
        e.move_bytes.assign(b.begin() + p, b.begin() + p + mlen); p += mlen;
        e.signature.assign(b.begin() + p, b.begin() + p + 64); p += 64;
        o.moves.push_back(std::move(e));
    }
    return true;
}

}  // namespace app_rules

}  // namespace transaction

}  // namespace zoobc
