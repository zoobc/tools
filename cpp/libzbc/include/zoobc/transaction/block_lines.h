// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's include/zoobc/transaction/block_lines.h: only what the tools call, unchanged.
#pragma once

#include <algorithm>
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "zoobc/common/result.h"
#include "zoobc/common/types.h"
#include "zoobc/transaction/sender_list.h"
#include "zoobc/util/transaction_util.h"

namespace zoobc {

namespace transaction {

namespace block_lines {

using Bytes = std::vector<uint8_t>;

constexpr const char* kPrefix = "block:";

constexpr const char* kBlock = "block";

constexpr const char* kAllow = "allow";

constexpr size_t kMaxLinesPerTransaction = 32;   // one SetBlockLines writes up to this many lines

constexpr size_t kEntryBytes = 32;

enum class Op : uint8_t { Remove = 0, Block = 1, Allow = 2 };

enum class Kind : uint8_t {
    Everything = 0, Funds = 1, Tokens = 2, Messages = 3, Games = 4, Trading = 5, Records = 6,
    Escrows = 7, Requests = 8, Nodes = 9, Bridge = 10, Governance = 11,
};

constexpr uint8_t kKindCount = 12;

enum class Who : uint8_t { Everybody = 0, Me = 1, Account = 2 };

inline const char* KindName(Kind k) {
    switch (k) {
        case Kind::Everything: return "everything";
        case Kind::Funds: return "funds";
        case Kind::Tokens: return "tokens";
        case Kind::Messages: return "messages";
        case Kind::Games: return "games";
        case Kind::Trading: return "trading";
        case Kind::Records: return "records";
        case Kind::Escrows: return "escrows";
        case Kind::Requests: return "requests";
        case Kind::Nodes: return "nodes";
        case Kind::Bridge: return "bridge";
        case Kind::Governance: return "governance";
    }
    return "?";
}

inline std::optional<Kind> KindByName(const std::string& s) {
    for (uint8_t i = 0; i < kKindCount; ++i)
        if (s == KindName(static_cast<Kind>(i))) return static_cast<Kind>(i);
    return std::nullopt;
}

inline const char* OpName(Op o) { return o == Op::Block ? kBlock : o == Op::Allow ? kAllow : "remove"; }

inline std::string Property(Kind k, Who w, const Bytes& entry = {}) {
    std::string p = std::string(kPrefix) + KindName(k) + ":";
    if (w == Who::Everybody) return p + "*";
    if (w == Who::Me) return p + "me";
    return p + sender_list::Hex(entry);
}

struct Line {
    Op op = Op::Block;
    Kind kind = Kind::Everything;
    Who who = Who::Everybody;
    Bytes entry;
    std::string property() const { return Property(kind, who, entry); }
    // The row's value as stored ("" for a removal).
    std::string value() const { return op == Op::Remove ? std::string() : OpName(op); }
};

// The lines of a body, or why it is malformed (refused at admission; a block carrying it is invalid): a count of 0 or
// above 32; an unknown op, kind or who; a "me" line about everything ("block everything from me" would freeze the
// account) or one that allows ("allow from me" means nothing); a missing entry or bytes after the last line; two lines
// of one body about one (kind, who, entry).
inline Result<std::vector<Line>> ParseBody(const Bytes& b) {
    auto bad = [](const std::string& why) { return Error{ErrorCode::ValidationError, "SetBlockLines: " + why + " (rule block_lines)"}; };
    if (b.empty()) return bad("the body is empty");
    const size_t n = b[0];
    if (n == 0 || n > kMaxLinesPerTransaction)
        return bad("a body carries 1 to " + std::to_string(kMaxLinesPerTransaction) + " lines, not " + std::to_string(n));
    std::vector<Line> out;
    size_t at = 1;
    for (size_t i = 0; i < n; ++i) {
        const std::string where = "line " + std::to_string(i) + ": ";
        if (b.size() - at < 3) return bad(where + "the body ends inside it");
        const uint8_t op = b[at], kind = b[at + 1], who = b[at + 2];
        at += 3;
        if (op > 2) return bad(where + "the op is 0 (remove), 1 (block) or 2 (allow), not " + std::to_string(op));
        if (kind >= kKindCount) return bad(where + "the kind is 0 to " + std::to_string(kKindCount - 1) + ", not " + std::to_string(kind));
        if (who > 2) return bad(where + "who is 0 (everybody), 1 (me) or 2 (an account), not " + std::to_string(who));
        Line l;
        l.op = static_cast<Op>(op);
        l.kind = static_cast<Kind>(kind);
        l.who = static_cast<Who>(who);
        if (l.who == Who::Me && l.kind == Kind::Everything) return bad(where + "an account cannot block itself from sending everything");
        if (l.who == Who::Me && l.op == Op::Allow) return bad(where + "a line about the account's own sending only blocks");
        if (l.who == Who::Account) {
            if (b.size() - at < kEntryBytes) return bad(where + "the body ends inside its entry");
            l.entry.assign(b.begin() + at, b.begin() + at + kEntryBytes);
            at += kEntryBytes;
        }
        for (const auto& e : out)
            if (e.kind == l.kind && e.who == l.who && e.entry == l.entry) return bad(where + "the body already names this line");
        out.push_back(std::move(l));
    }
    if (at != b.size()) return bad(std::to_string(b.size() - at) + " bytes follow the last line");
    return out;
}

inline Bytes EncodeBody(const std::vector<Line>& lines) {
    Bytes b;
    b.push_back(static_cast<uint8_t>(lines.size()));
    for (const auto& l : lines) {
        b.push_back(static_cast<uint8_t>(l.op));
        b.push_back(static_cast<uint8_t>(l.kind));
        b.push_back(static_cast<uint8_t>(l.who));
        if (l.who == Who::Account) b.insert(b.end(), l.entry.begin(), l.entry.end());
    }
    return b;
}

}  // namespace block_lines

}  // namespace transaction

}  // namespace zoobc
