// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Rule bridge_reader_check (bundle 700, owner decision D192): a regular check that every bridge node's reading of
// Ethereum is up to date, by an answer nobody can copy, counted and charged like the storage duty.
//
// Rounds. The check's round r is the storage round: blocks [r x E, (r + 1) x E), E = storage_proof_epoch_blocks. A round
// is under the rule when the rule is active at its first block. Its QUESTION is fixed by the chain: the newest Ethereum
// block whose timestamp is at or below Q(r) = (timestamp of block r x E - 1) - L, L = bridge_check_lag_seconds (default
// 1,200: twenty minutes, past Ethereum's finality of about thirteen). Its ANSWER is that block's number and hash.
// Who is asked: the members of the bridge set in force at the end of block r x E - 1 whose node is a counted registry node
// there ("the asked"), recorded at the end of that block with n, T(n) and Q(r) (tables bridge_check_round,
// bridge_check_asked) and read from there by the commitment's judgement, the tally and the route. Nothing is asked while
// no set is in force (no bridge is open).
//
// The answer goes in two steps, one fee-free AttestEvent per node and round from the node's own key account:
//   id     ZBCHK3:ethereum:<r, canonical decimal>
//   value  <commitment, 64 lower-case hex> | -                           the hidden answer of round r (- when none)
//          [;<o dec>:<number dec>:<hash 64 hex>:<salt 64 hex>]           the key that opens the node's answer of round o
// commitment = SHA3-256("ZBC-BRIDGE-CHECK-V1" | genesis hash | the member's second key (48 bytes) | LE64(r) | LE64(number) |
//              hash | salt): it names the member, so another member's commitment opens for nobody else.
// The transaction is stored (tables bridge_check_commit, bridge_check_open) only when: it is in a block of round r; the
// sender is a counted registry node's attester account at the block before; with a commitment, its node is one of round
// r's asked and has no commitment of round r yet; with an opening, o is r - 1 or r - 2, the node's commitment of round o is
// stored and not opened, and it opens it. Anything else stores nothing (a no-op, its fee 0) and admission refuses it with
// the same words; an id or a value not in this one spelling is refused at admission and makes a block invalid.
//
// The tally of round r at the end of block (r + 3) x E (the openings of round r come in rounds r + 1 and r + 2): an answer
// is CONFIRMED when the openings of at least T(n) = floor(2n/3) + 1 of the asked give it, n the set's number of keys.
// With none confirmed, or in survival mode, the round counts for nobody. Otherwise each asked node that is a counted
// registry node at the block before gets a row in bridge_check_result: agreed (0, it opened the confirmed answer), silent
// (1, no commitment, or none opened) or wrong (2, it opened another answer).
//
// A member that fails twice in a row stops counting as a bridge node until it answers again: from the rule's height a
// member whose TWO newest rows of the window (the W rounds up to the last tallied round, rows of rounds that began at or
// above its node's present registration height) are both silent or wrong is left out of the set's counting members
// (bridge_set_state::CountingMembers): its deposit votes and release parts are not taken. Every quorum stays counted on all
// the set's keys. One failed round alone takes nobody out (it is still counted and charged); a later agreed row brings it
// back. Each tally's outcome is recorded (bridge_check_tally: recorded, blind, survival): a round in which no answer had
// T(n) openings is blind, the check said nothing that round. The set's next formation reads the same rows (rule
// bridge_set_handover, bridge_set_state BridgeMemberSeenLive and CheckDeadMembers): an agreed answer makes a member seen
// live; a member that does not count and agreed no round of the whole period leaves at the formation. A failing member
// still signs handovers.
//
// The charge, with the storage penalty's figures (storage/duty_miss.h: W = storage_miss_window_epochs, F =
// storage_miss_forgiven, B = storage_miss_score_bps) and its count: the rows of round r that are silent or wrong, of a node
// in the registry after block h = (r + 3) x E + R + 1 (R = max_rollback_height), whose failed rows in the window that ends
// at round r (rounds under the rule, begun at or above its registration height) number more than F, lower its stored
// score by B / 10,000 of the maximum at block h, in the score road's step (the fact storage_charges, shared with the
// storage duty), on the apply path and in the fork weigher's replay alike (ChargesAt). Not taken in survival mode.
//
// What the check proves, said plainly: that a bridge node knows recent Ethereum on time. Not that it read it with its own
// reader: a block hash can be asked from a public provider, and the chain cannot tell.
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <vector>

#include "zoobc/common/result.h"
#include "zoobc/transaction/bridge_set.h"

namespace zoobc {
namespace database { class Database; }
namespace transaction {
class AccountState;
namespace bridge_check {

constexpr char kRule[] = "bridge_reader_check";
constexpr char kPrefix[] = "ZBCHK3:";
constexpr char kIdPrefix[] = "ZBCHK3:ethereum:";
constexpr int64_t kLagSecondsDefault = 1200;   // bridge_check_lag_seconds
constexpr uint64_t kTallyRounds = 3;           // round r is tallied at the first block of round r + 3
constexpr char kCommitTag[] = "ZBC-BRIDGE-CHECK-V1";

enum Outcome : int { kAgreed = 0, kSilent = 1, kWrong = 2 };
// A tally's outcome (table bridge_check_tally).
enum TallyOutcome : int { kTallyRecorded = 1, kTallyBlind = 2, kTallySurvival = 3 };

using Hash32 = bridge_set::Hash32;

struct Opening {
    uint64_t round = 0;
    uint64_t number = 0;
    Hash32 hash{};
    Hash32 salt{};
};
struct Value {
    bool has_commitment = false;
    Hash32 commitment{};
    std::optional<Opening> opening;
};

// Whether the id begins with the check's prefix (its spelling is ParseId's question).
bool IsCheckEvent(const std::string& event_id);
// Whether the id is the check's under the rule at `block_height`: it is then judged and stored by this file.
bool Routed(const std::string& event_id, uint32_t block_height);
// The same with the rule states given (`active(rule)`): what transaction/fee_free_attestation.h builds on.
bool RoutedWith(const std::string& event_id, const std::function<bool(const char* rule)>& active);
Result<uint64_t> ParseId(const std::string& event_id);
std::string FormatId(uint64_t round);
Result<Value> ParseValue(const std::string& value);
std::string FormatValue(const Value& value);
// "" when the id and value are in their one spelling; else the words.
std::string SpellingProblem(const std::string& event_id, const std::string& value);
Hash32 Commitment(const Hash32& genesis, const bridge_set::Key& member, uint64_t round, uint64_t number, const Hash32& hash,
                  const Hash32& salt);

// Creates the three tables (every chain has them; empty below the rule's height).
void EnsureSchema(database::Database& db);

// E (storage_proof_epoch_blocks) and L (bridge_check_lag_seconds) as the chain has them; E is 0 when unusable.
uint32_t RoundBlocks(database::Database& db);
int64_t LagSeconds(database::Database& db);
// Whether round r is under the rule (judged at its first block).
bool RuleRound(uint64_t round, uint32_t E);
// Q(r) as recorded at the end of block r x E - 1 (bridge_check_round); no value when round r was not recorded (no set in
// force then, or the round is not under the rule).
Result<std::optional<int64_t>> QuestionTime(database::Database& db, uint64_t round);

struct Asked {
    int64_t node_id = 0;
    bridge_set::Key key{};
    uint32_t place = 0;
};
struct RoundAsk {
    bool set_in_force = false;
    uint64_t epoch = 0;                 // the set's epoch
    uint32_t keys = 0;                  // n
    uint32_t needed = 0;                // T(n)
    std::vector<Asked> asked;           // in the set's order of places
};
// Round r's asked as recorded at the end of block r x E - 1 (bridge_check_round, bridge_check_asked): the set in force
// there, its members that are counted registry nodes there. Nothing is read "as of" an earlier block (BRCR70 H1: a node
// that joined from a snapshot holds only each node's newest liveness row, so a registry read as of r x E - 1 could differ
// from a full node's); the tables travel in the snapshot and are rolled back by height.
Result<RoundAsk> AskedIn(database::Database& db, uint64_t round);
// The end of block `height`: when height + 1 is a round's first block and that round is under the rule, records the round
// (the set in force at `height`, its counted members, Q = timestamp - L). Returns the lines to log.
Result<std::vector<std::string>> RecordRoundAtBlockEnd(database::Database& db, uint32_t height, int64_t timestamp);

// Why the attestation stores nothing in the block at `block_height` ("" when it is stored). An error with code
// bridge_set_state::kInvalidCode is the transaction's own fault (its spelling): admission refuses it, a block that carries
// it is invalid. Any other error is a storage fault.
Result<std::string> AttestationProblem(const AccountState& accounts, const std::vector<uint8_t>& sender,
                                       const std::string& event_id, const std::string& value, uint32_t block_height);
// Writes what AttestationProblem accepted; a state refusal (ErrorCode::ValidationError) writes nothing.
Result<void> ApplyAttestation(AccountState& accounts, const std::vector<uint8_t>& sender, const std::string& event_id,
                              const std::string& value, uint32_t block_height);

// The end of block `height`: the tally of round height / E - 3 when `height` is a round's first block. Returns the lines
// to log. `survival`: the chain is in survival mode at this block (no node's row is written; the tally's outcome, survival,
// is, as a blind round's is). An error is a storage fault.
Result<std::vector<std::string>> TallyAtBlockEnd(AccountState& accounts, uint32_t height, bool survival);

// The last round whose tally block is at or below `as_of`.
std::optional<uint64_t> LastTalliedRound(uint32_t as_of, uint32_t E);
// The members whose two newest rows of the window that ends at the last round tallied at or below `as_of` are both silent
// or wrong (one failed round never takes a node out; BRCR70 M2),
// of the nodes `registered` names (node id -> its present registration height; rows of rounds begun below it are not
// read). Empty below the rule's height.
Result<std::set<int64_t>> FailingAt(database::Database& db, uint32_t as_of, const std::map<int64_t, uint32_t>& registered);

struct Row {
    int64_t node_id = 0;
    uint64_t round = 0;
    int result = kAgreed;
    uint32_t height = 0;   // the tally block
};
// A node's rows of rounds from..to written at or below as_of, in round order.
Result<std::vector<Row>> RowsOf(database::Database& db, int64_t node_id, uint64_t from, uint64_t to, uint32_t as_of);

struct Charge {
    int64_t node_id = 0;
    uint64_t round = 0;
    uint32_t count = 0;    // its failed rows in the window (above the forgiven)
    int64_t units = 0;
};
// The charges the score road's step takes at block h (see the top of this file), in node-id order. A failed read is an
// error, never "no charge".
Result<std::vector<Charge>> ChargesAt(database::Database& db, uint32_t h, const std::map<int64_t, uint32_t>& registered);
// The tally block whose charge falls at block h, when the charge reads one (for the fork weigher's "not quiet").
std::optional<uint32_t> ChargedTallyAt(database::Database& db, uint32_t h);

}  // namespace bridge_check
}  // namespace transaction
}  // namespace zoobc
