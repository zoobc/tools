// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Rule outside_sources (bundle 700, owner decision D151): an outside source declared on the chain, which the registry nodes
// fetch by themselves at its rounds and attest; two thirds of the counted registry decide each round's value, as every
// generic oracle event is decided (BlockService::ProcessOracleResolution, unchanged).
//
// DeclareSource (69), from any account. Body, little-endian, exactly:
//   url_len(u16, 1-256) | url | pointer_len(u8, 0-128) | pointer | first_height(u32) | interval(u32) | rounds(u16, 1-1,000) |
//   form(u8) | decimals(u8)
//   url      https:// followed by a host NAME (lower case letters, digits, '-' and '.', at least two labels, the last not all
//            digits: no IP address, no port, no user part) and optionally a path from '/' (printable ASCII, no space, no '#')
//   pointer  an RFC 6901 JSON pointer (empty: the whole document; else from '/'), printable ASCII
//   rounds   round k (0 <= k < rounds) is at height first_height + k x interval; interval is 0 with one round, else at least
//            kMinIntervalBlocks; the first round is above the carrying block and the last at most VOUCHER_MAX_LIFETIME_BLOCKS
//            (a year) past it
//   form     0: a number (a JSON number, or a string holding one), rounded half away from zero to `decimals` places
//            (0-18) and written as the whole number of those units ("123.456" with 2 decimals is "12346"); it must fit
//            a signed 64-bit integer. 1: text (a JSON string of 1-64 printable ASCII bytes, true, false, or a whole
//            number), written as it is; decimals is 0.
// No recipient, no escrow part (the escrow table leaves the kind out). The source's id is the declaring transaction's id.
//
// Round k is the oracle event ZBSRC1:<source id, decimal>:<round height, decimal>. Under the rule an AttestEvent of such an
// id is stored only when its source exists, its height is one of the source's rounds and has been reached (the round's
// block or later), the round is undecided and at most kTallyTailBlocks behind the block, and its value has the source's
// form (ValueShapeProblem); any other is a no-op with its fee (0) paid, and
// admission refuses it with the same words. Any registry node's attestation counts (rule oracle_registered_only).
//
// The price: the size floor; plus, to the longevity pool, the rent of a kRecordBytes record from the carrying block to
// kTallyTailBlocks after the last round, and the rounds' duties: per round, the minimum fee of an AttestEvent of
// kDutyBodyBytes times the registry nodes at the block before (each of them attests each round as a fee-free duty).
//
// State: table outside_source, one row per version (block_height, latest), keyed by the source's id; it travels in a snapshot
// from the rule. A source is never changed after its declaration; its rounds are its life.
//
// The fetcher is node code, not a rule (services/source_fetcher.h): fetching, extracting (source_fetcher::ValueFrom) and
// rounding (RoundDecimal, below) are the same code on every node, and a node that cannot fetch abstains.
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "zoobc/common/result.h"
#include "zoobc/database/database.h"

namespace zoobc {
namespace transaction {
namespace outside_source {

constexpr const char* kRule = "outside_sources";
constexpr const char* kEventPrefix = "ZBSRC1:";
constexpr size_t kMaxUrlBytes = 256;
constexpr size_t kMaxPointerBytes = 128;
constexpr uint16_t kMaxRounds = 1000;
constexpr uint32_t kMinIntervalBlocks = 4;
constexpr size_t kMaxTextBytes = 64;
constexpr uint8_t kMaxDecimals = 18;
constexpr uint64_t kRecordBytes = 512;
constexpr uint32_t kTallyTailBlocks = 720;   // oracle_tally_window: a round's attestations count this long
// An attestation body of a round at its longest: the id (7 + 20 + 1 + 10) and a 64-byte value, with their 4-byte lengths.
constexpr uint32_t kDutyBodyBytes = 4 + 38 + 4 + 64;

enum class Form : uint8_t { Number = 0, Text = 1 };

struct Body {
    std::string url;
    std::string host;      // derived from url
    std::string pointer;
    uint32_t first_height = 0;
    uint32_t interval = 0;
    uint16_t rounds = 0;
    Form form = Form::Number;
    uint8_t decimals = 0;
};

// The body as the rule allows it, judged on its bytes alone (the same answer at admission and in a block, whatever the
// height: the bounds on the heights are SpanProblem's), or the words refusing it.
Result<Body> Parse(const std::vector<uint8_t>& body);
std::vector<uint8_t> Encode(const Body& body);
// The heights of the declaration against the block that carries it (`at_height`): "" when they fit.
std::string SpanProblem(const Body& body, uint32_t at_height);
// The host of an https:// URL as the rule allows it, or "" when the URL is not one (exposed for the fetcher and tests).
std::string HostOf(const std::string& url);
uint32_t LastRound(const Body& body);
bool IsRound(const Body& body, uint32_t height);

std::string EventId(int64_t source_id, uint32_t round_height);
bool IsSourceEvent(const std::string& event_id);
// A round of a declared source is a registry node's fee-free duty under rule outside_sources: the id and the rule
// (`active(rule)`, the block's rule states), never the state. What transaction/fee_free_attestation.h builds on.
inline bool RoutedWith(const std::string& event_id, const std::function<bool(const char* rule)>& active) {
    return IsSourceEvent(event_id) && active(kRule);
}
// The source id and round height an event id names, in its one spelling (the decimal numbers EventId writes).
bool ParseEventId(const std::string& event_id, int64_t& source_id, uint32_t& round_height);
// "" when `value` has the source's form.
std::string ValueShapeProblem(const Body& body, const std::string& value);
// Exposed for tests: a decimal number (optional '-', digits, optional '.' digits, optional exponent) rounded half away from
// zero to `decimals` places, as the whole number of those units, or the words why it is none.
Result<std::string> RoundDecimal(const std::string& number, uint8_t decimals);

struct Row {
    int64_t source_id = 0;
    std::vector<uint8_t> owner;    // the account that declared it
    Body body;
    uint32_t made_height = 0;
    uint32_t block_height = 0;
};

// The table (Blockchain::Initialize): every node creates it, empty until the rule; it travels in a snapshot from the rule.
Result<void> EnsureTable(database::Database& db);
Result<std::optional<Row>> Newest(database::Database& db, int64_t source_id);
Result<void> Write(database::Database& db, const Row& row, uint32_t block_height);
// The rounds due in [from_height, to_height]: for each source, its latest round at or below to_height when that round is
// at or above from_height, ordered by that round's height then the source's id, at most `limit` (the fetcher's read: a
// source with no round in the window takes no place in it, however long its life).
struct DueRound { Row source; uint32_t round_height = 0; };
// A page starts after (after_round, after_id) in that order (the fetcher pages past the rounds it tried).
Result<std::vector<DueRound>> DueRounds(database::Database& db, uint32_t from_height, uint32_t to_height, size_t limit,
                                        uint32_t after_round = 0, int64_t after_id = INT64_MIN);
// Up to `want` rounds due in [from_height, to_height] that `skip` does not refuse (the rounds a node tried already), read page
// by page past the skipped ones, in DueRounds' order: rounds already tried never hold a newer one's place.
Result<std::vector<DueRound>> UntriedDueRounds(database::Database& db, uint32_t from_height, uint32_t to_height, size_t want,
                                               const std::function<bool(const DueRound&)>& skip);
// Newest first, at most `limit` (the API's list).
Result<std::vector<Row>> Recent(database::Database& db, size_t limit);
// Under the rule, why an AttestEvent of `event_id` with `value` at `at_height` stores nothing ("" when it counts); the event
// id is a source's (IsSourceEvent). A read that fails is an error.
Result<std::string> AttestationProblem(database::Database& db, const std::string& event_id, const std::string& value, uint32_t at_height);

}  // namespace outside_source
}  // namespace transaction
}  // namespace zoobc
