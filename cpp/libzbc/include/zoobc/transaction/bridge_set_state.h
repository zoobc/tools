// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// The bridge set on the chain (bundle 609): what the rules of the set read and write, beside AccountState's
// version-2 bridge tables. Free functions over the database, so that the executor, the block's end, admission's
// mirror, the API and the tests ask the same question of the same rows.
//
// Rule bridge_declaring_nodes (this file's first part): a registry node declares that it carries the bridge with
// one key, the BLS12-381 key of zoobc_bridge/bls.h, and a proof of possession made for its own node key; it takes
// the declaration back with the value `-`. Table bridge_declaration keeps every version (a key once shown by a
// node is never another node's, so no version is ever forgotten): a node's newest row is its declaration, live
// when it holds a key.
//
// Rule bridge_set_per_period (the second part; in 0.6.9 its first half): the set of a chain whose bridge is not open
// yet, the provisional epoch 0, which the opening turns into the set in force. Rule bridge_set_handover (bundle 700)
// its second half: the set of an open bridge changes by a handover (the next set formed at a period's first block,
// signed by more than two thirds of the outgoing set and of the incoming one with ZBSET3, then in force).
#include <algorithm>
#include <cstdint>
#include <functional>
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
namespace bridge_set_state {

// Creates the tables of the bridge set (every chain has them; they stay empty below their rules' heights).
void EnsureSchema(database::Database& db);

struct Declaration {
    bool found = false;              // the node has a row at all
    bool live = false;               // its newest row holds a key (not taken back)
    int64_t node_id = 0;
    bridge_set::NodeKey node_public_key{};   // the node key at the row's block (what a proof names)
    bridge_set::Key key{};           // live only
    bridge_set::Part proof{};        // live only
    uint32_t block_height = 0;
};
// The node's newest row at or below `as_of`. `found` false when it has none.
Result<Declaration> DeclarationOf(database::Database& db, int64_t node_id, uint32_t as_of);
// Every node's newest row at or below `as_of` that holds a key, by node id.
Result<std::vector<Declaration>> LiveDeclarations(database::Database& db, uint32_t as_of);
// The node that showed `key` in any row at any height; no value when none did.
Result<std::optional<int64_t>> NodeThatShowedKey(database::Database& db, const bridge_set::Key& key);

// Whether `event_id` is a version-3 attestation whose rule is active at `block_height`: it is then judged and
// stored by this file (a declaration in its own table; an opening vote as an oracle attestation, which only the
// opening's own step counts), a failing one a no-op with its fee paid.
bool Routed(const std::string& event_id, uint32_t block_height);
// The same question with the rule states given: `active(rule)` says whether that rule applies to the block (Routed asks
// the rule clock at `block_height`; a tool asks the node). It reads the id and the rules only, never the state. This is
// what transaction/fee_free_attestation.h builds the fee-free attestation ids from.
bool RoutedWith(const std::string& event_id, const std::function<bool(const char* rule)>& active);
// Why the attestation would store nothing in the block at `block_height` (the registry as of block_height - 1);
// empty when it would be stored, or when Routed() is false. Admission asks the same question
// (bridge_rules::MirroredAt), so the mempool keeps out what would be a no-op.
// An error with code kInvalidCode is not a storage fault: the transaction's own bytes are wrong (a key that is no
// point, a proof of possession that does not check), as a bad signature is. Admission refuses it with the error's
// words and a block that carries it is invalid: the executor fails the block on it. It is judged after every check
// that only reads, so a transaction that would be a no-op anyway costs no curve work. Any other error is a storage
// fault.
constexpr ErrorCode kInvalidCode = ErrorCode::InvalidArgument;
Result<std::string> AttestationProblem(const AccountState& accounts, const std::vector<uint8_t>& sender,
                                       const std::string& event_id, const std::string& value, uint32_t block_height);
// Writes what AttestationProblem accepted. A state refusal (ErrorCode::ValidationError) writes nothing; kInvalidCode
// fails the block (above); any other error is a storage fault.
Result<void> ApplyAttestation(AccountState& accounts, const std::vector<uint8_t>& sender, const std::string& event_id,
                              const std::string& value, uint32_t block_height);
// Whether `event_id` is an opening vote under its rule at `block_height`: the one version-3 attestation that is a
// fee-free duty only when it declares a fee of 0 (a bridge node's vote); the release authority's pays by size.
bool IsOpeningAt(const std::string& event_id, uint32_t block_height);

// ---------------------------------------------------------------------------------------------------------------
// Rule bridge_set_per_period: the set, one row version per change in table bridge_set.
// ---------------------------------------------------------------------------------------------------------------
constexpr char kEthereum[] = "ethereum";   // the one chain a set exists for

// The figures of a set, compiled by the chain's id (consensus::GenesisChainId); a test chain's genesis may state
// its own (consensus parameters bridge_set_period_blocks, bridge_min_registry_blocks, bridge_min_nodes).
struct Figures {
    uint32_t period_blocks = 0;        // a set is computed at the end of each block whose height is a multiple of it
    uint32_t min_registry_blocks = 0;  // W: a node is eligible this many blocks after it registered
    uint32_t min_nodes = 0;            // the floor: a set is never formed with fewer keys
    // G, consensus parameter bridge_genesis_nodes_count_from_block (rule bridge_genesis_nodes_eligible_together): the
    // block from which every node in the registry since block 0 counts, together; W when the genesis names none (0..W).
    uint32_t genesis_from_block = 0;
    bool genesis_from_block_stated = false;   // the genesis names it (then the first set forms only at G + k x step)
};
Figures CompiledFigures(const std::string& chain_id);
Result<Figures> FiguresOf(database::Database& db);

enum SetState : int {
    kProvisional = 0,   // epoch 0 before the bridge is open: nothing on Ethereum knows it
    kFormed = 1,        // waits for its handover
    kInForce = 2,
    kDissolved = 3,     // a provisional set that fell below the floor
};

struct SetRow {
    bool found = false;
    std::string chain;
    uint64_t epoch = 0;
    std::vector<bridge_set::Member> members;   // in the set's order; empty when dissolved
    bridge_set::Hash32 keys_root{};
    bridge_set::Key key_sum{};
    bool has_guardian = false;         // false while provisional
    bridge_set::Address guardian{};
    int state = kProvisional;
    uint32_t formed_height = 0;
    uint32_t in_force_height = 0;
    uint32_t block_height = 0;         // the height of this version
    uint32_t Size() const { return static_cast<uint32_t>(members.size()); }
};
// The newest version at or below `as_of` of epoch `epoch`; `found` false when the epoch has none there.
Result<SetRow> SetOfEpoch(database::Database& db, const std::string& chain, uint64_t epoch, uint32_t as_of);
// The newest epoch that has a version at or below `as_of`, in that version.
Result<SetRow> NewestSet(database::Database& db, const std::string& chain, uint32_t as_of);
// The set whose keys count at `as_of`: the newest epoch whose newest version there is in force. `found` false
// when none is (no bridge is open).
Result<SetRow> SetInForce(database::Database& db, const std::string& chain, uint32_t as_of);

// Whether a bridge to `chain` is open on this chain (its bridge_chain row exists).
Result<bool> BridgeOpen(database::Database& db, const std::string& chain);

// A genesis "bridge" section (the 0.6.3 design: bridge_chain written at opened_height 0, the coins, a committee) on a
// chain that lists a rule of bundle 609 is a dead bridge: its row counts as open, so no set forms, no opening can be
// voted and no deposit is tallied. The genesis builder refuses such a genesis and the node refuses to start on one, with
// this one sentence (BRO70 point 1).
//   VoteBundleRuleListed: the rule of bundle 609 that `listed` says the genesis lists (bridge_opens_by_vote when it is
//     listed, else the first in the table); empty when it lists none.
//   GenesisBridgeRefusal: the sentence, naming the field and that rule.
//   GenesisBridgeProblem: the node at start: the sentence when the database holds a bridge_chain row of opened_height 0
//     and a consensus parameter rule.<name> of bundle 609; empty otherwise. A read that fails is an error.
std::string VoteBundleRuleListed(const std::function<bool(const std::string&)>& listed);
std::string GenesisBridgeRefusal(const std::string& rule);
Result<std::string> GenesisBridgeProblem(database::Database& db);

// The block a node was ADMITTED to the registry (its time in the registry counts from there, not from the block it
// joined the queue). The registry's rows keep the queue's block (registration_height) and a snapshot carries only a
// node's newest row below its safe height, so no node can read an admission out of history: table
// bridge_node_admission records it at the admission's own block, from the rule's height.
//   RecordAdmissions: at the end of block `height`, every node whose registry row of this height says Registered and
//     whose row before it does not (or which has none before it) is written with this height.
//   AdmittedAt: the newest recorded admission of the node at or below `as_of`; for a node with none (it was in the
//     registry when the rule began) its row's registration height, which for a genesis node is 0.
Result<void> RecordAdmissions(database::Database& db, uint32_t height);
Result<uint32_t> AdmittedAt(database::Database& db, int64_t node_id, uint32_t registration_height, uint32_t as_of);
// E(h): the nodes that can be in a set at the end of block `height`: counted registry nodes there (registered, not
// suspended) with a declaration, admitted to the registry at least `figures.min_registry_blocks` blocks ago (from rule
// bridge_genesis_nodes_eligible_together's height, a node admitted at block 0 from block `figures.genesis_from_block`);
// by node id.
Result<std::vector<bridge_set::Member>> EligibleAt(database::Database& db, uint32_t height, const Figures& figures);
// Rule bridge_genesis_nodes_eligible_together (bundle 700, D203 and the coordinator's ruling on BROR70 F1): every node
// admitted at block 0 (a genesis registry node never admitted again: a node that leaves and comes back counts from its
// new admission; a genesis place whose key is rotated keeps its age) can be in a set from the one block G the genesis
// states (bridge_genesis_nodes_count_from_block), together, or W after its admission, whichever is earlier; every node
// admitted later still waits W. And while no set stands on a chain whose genesis states G, a set is formed only at the
// end of a block G + k x FirstSetStep (k >= 0), each time with every node eligible then, so the first declarations to
// land never fix the set alone. A formed set stands until the next period's first block. A genesis that names no G
// (both test chains) gets G = W: nothing changes there.
constexpr char kGenesisNodesRule[] = "bridge_genesis_nodes_eligible_together";
constexpr uint32_t kFirstSetStepBlocks = 240;   // about an hour at 15 s
// The genesis builder refuses a G whose next period's first block is this close or closer (about 4 hours at 15 s).
constexpr int64_t kGenesisBlockPeriodMargin = 960;
inline uint32_t FirstSetStep(const Figures& figures) { return std::max<uint32_t>(1, std::min(kFirstSetStepBlocks, figures.period_blocks)); }
// The first height at which a node admitted at `admitted_height` can be in a set; `genesis_together`: the rule above is
// active at the height asked about.
inline uint64_t EligibleFrom(uint32_t admitted_height, const Figures& figures, bool genesis_together) {
    const uint64_t waited = static_cast<uint64_t>(admitted_height) + figures.min_registry_blocks;
    if (genesis_together && admitted_height == 0) return std::min<uint64_t>(waited, figures.genesis_from_block);
    return waited;
}
// The set the eligible nodes form: all of them, the bridge_set::kMaxKeys of highest participation score when more
// (then by node id), in the set's order. No value when they are fewer than the floor. Keys that add up to the
// point at infinity form no set: the node of highest id is left out until they do not (two keys of one holder can
// be made to cancel; nobody else's can).
Result<std::optional<bridge_set::Set>> FormSet(database::Database& db, uint64_t epoch, std::vector<bridge_set::Member> eligible,
                                               const Figures& figures);

// The end of block `height` under rule bridge_set_per_period. While no bridge is open: with no provisional set,
// epoch 0 is formed at the end of any block whose eligible nodes reach the floor; a provisional set is computed
// again at the end of each block whose height is a multiple of the period, written again when it differs and
// dissolved when the eligible nodes are fewer than the floor. Once a bridge is open, under rule bridge_set_handover:
// at the end of each block whose height is a multiple of the period, while no formed set waits, the next set is
// formed (NextSetAt); then a formed set whose stored handover parts number more than two thirds of the outgoing
// set's keys and more than two thirds of its own comes into force in that block. Returns the lines to log. An error
// is a storage fault.
Result<std::vector<std::string>> ProcessSetAtBlockEnd(database::Database& db, uint32_t height);

// ---------------------------------------------------------------------------------------------------------------
// Rule bridge_set_handover (bundle 700): the set of an open bridge changes by a handover to the next epoch, the
// contract's changeKeySet. The outgoing set and the incoming one sign the contract's keySetDigest of the incoming set
// (epoch, root, sum, number, guardian) with ZBSET3:ethereum:<epoch>, value <key, 96 hex>:<part, 192 hex>; the chain
// stores a part only after it checked it against that key, and the incoming set comes into force in the block where
// more than two thirds of each side's keys have a part stored. Rows and parts are never pruned: anybody can deliver
// a handover to the contract, in epoch order, at any later time.
// ---------------------------------------------------------------------------------------------------------------
constexpr char kHandoverRule[] = "bridge_set_handover";

// Rule bridge_guardian_named (bundle 700): who may name the next guardian (the trigger) is kept apart from what the
// next formation does with it (the formation). The trigger of this rule (rule bridge_guardian_voted, below, adds the
// members' vote and makes this one the fallback): the release authority, from its own account,
// paying the fee by size, with ZBGRD3:ethereum, value the guardian's 40 hex (all zeros: no guardian), while a bridge
// to ethereum is open; stored in table bridge_guardian_named (one row a block, the block's last naming kept; never
// pruned, carried by a snapshot, cut by a rollback). The formation: at a period's first block, while no formed set
// waits, the next set takes the newest guardian named at or below that block, and is formed with the same members
// when only the guardian changes.
constexpr char kGuardianRule[] = "bridge_guardian_named";
// Whether `event_id` is a guardian's naming under its rule at `block_height`.
bool IsGuardianNamingAt(const std::string& event_id, uint32_t block_height);
// An attestation the release authority sends from its own account paying the fee by size, not a fee-free duty: an
// opening (ZBOPEN3) or a guardian's naming (ZBGRD3), at their rules' heights.
bool IsAuthorityNamingAt(const std::string& event_id, uint32_t block_height);
// The same with the rule states given (`active(rule)`: whether it applies to the block): what the command-line tools ask with
// the rules the node says apply to the next block (tools/tx_common.h apply_attest_default_fee, part 13 of REP2-70).
bool IsAuthorityNamingWith(const std::string& event_id, const std::function<bool(const char*)>& active);
// Rule bridge_guardian_voted (bundle 700; the owner, 2 December: "the bridge nodes vote, with the release authority as
// fallback"). The same id, ZBGRD3:ethereum, from the node key of a counting member of the set in force is that
// member's VOTE for the next guardian, a fee-free duty (table bridge_guardian_vote, one row a member a block, at most
// kGuardianVotesAPeriod rows a member a period; the member's newest row of a period is its vote, so it may change it).
// A period is the blocks whose height / bridge_set_period_blocks is the same. At the end of a period's first block the
// votes of the period that ended are tallied: only the votes of members of the set in force that count at that block
// are taken, and a value that more than two thirds of ALL the set's keys named (floor(2k/3) + 1 of k keys, the number
// every other count of the bridge needs) is the guardian the members named (table bridge_guardian_voted, one row at
// the tally's block). A member that does not count cannot vote; the number needed does not fall with it.
// Votes do not carry into the next period; a result stands until another vote's result.
// How the two meet (PendingGuardian, the one place the formation asks): the newest result of a vote when there is one,
// whatever the release authority named before or after it; the authority's newest naming only on a bridge whose
// members never decided by vote. A stolen authority key cannot undo what the members voted, in that period or later.
// Neither table is pruned; both are carried by a snapshot and cut by a rollback.
constexpr char kGuardianVoteRule[] = "bridge_guardian_voted";
constexpr uint32_t kGuardianVotesAPeriod = 4;   // a vote and three changes: what one member can store free in a period
// Whether a member's vote is taken at `block_height` (both guardian rules apply).
bool GuardianVotedAt(uint32_t block_height);

struct GuardianVoteRow {
    int64_t node_id = 0;
    bridge_set::Address guardian{};
    uint32_t block_height = 0;
    bool counts = false;                 // its node is a member of the set that counts at the tally's `as_of`
};
struct GuardianTally {
    uint32_t first = 0, last = 0;        // the period's blocks read
    uint32_t keys = 0;                   // the keys of the set
    uint32_t counting = 0, needed = 0;   // the set's members that count (whose votes are taken), and more than two thirds of `keys`
    std::vector<GuardianVoteRow> votes;  // each node's newest vote of the period, by node id
    std::optional<bridge_set::Address> reached;   // the value `agreed` counting members named, when agreed >= needed
    uint32_t agreed = 0;                 // the most counting members that named one value
};
// The votes stored in blocks first..last, each node's newest, taken from the members of `set` that count at `as_of`,
// against more than two thirds of all keys of `set`.
Result<GuardianTally> TallyGuardianVotes(database::Database& db, const SetRow& set, uint32_t first, uint32_t last, uint32_t as_of);
// The running period at `tip`: its votes so far, counted over the set in force's counting members at `tip`.
Result<GuardianTally> RunningGuardianVotes(database::Database& db, uint32_t tip);

struct PendingGuardian {
    bool found = false;                  // somebody named a guardian at or below as_of
    bool by_vote = false;                // the members' vote (else the release authority)
    bridge_set::Address guardian{};
    uint32_t block_height = 0;           // the tally's block, or the authority's naming
};
// The guardian the next formation takes at `as_of` (see above); below rule bridge_guardian_voted the authority's alone.
Result<PendingGuardian> PendingGuardianAt(database::Database& db, uint32_t as_of);

// The floor of an open bridge's set: the larger of the chain's figure and the smallest number of keys the opened
// contract takes (bridge_chain.min_keys; the contract refuses a set below it for good).
Result<uint32_t> FloorInForce(database::Database& db, const Figures& figures);

// Whether the chain has seen the member (its key, its node) live in the `window` blocks up to `height`: a handover part
// (ZBSET3) or a release part (ZBREL3) of that key stored in that window, or, from rule bridge_reader_check's height, an
// AGREED answer of that member's node to the reader's check tallied in that window (bridge_check_result, result 0). Read
// from the chain alone, the same on every node, after a rollback and from a snapshot (the check's rows are kept two
// periods at least: services/prune_rules.h BridgeCheckLastReader). The one place the next set asks whether a member
// answers.
// `registered_at`: the node's present registration height (0: none known); an answer of a round begun below it is not
// read (the second reading's L10: a node registered again does not borrow its answers of before).
Result<bool> BridgeMemberSeenLive(database::Database& db, const bridge_set::Key& key, int64_t node_id, uint32_t height,
                                  uint32_t window, uint32_t registered_at = 0);
// Rule bridge_reader_check (the integration of 0.7.0, the coordinator's ruling ii): the members of `current` the check
// shows dead at block `height`, by node id: a member whose node does NOT count (its two newest rows of the check's
// window are silent or wrong, bridge_check::FailingAt) AND has no agreed answer tallied in the `period` blocks up to
// `height`, in a period in which at least one round was tallied with an agreed answer (a blind round counts for nobody
// and makes nobody dead). Empty below the rule's height or when no round of the period was agreed. Answers of rounds begun
// below the node's present registration are not read. A member that leaves for this has its declaration ended in the
// block that forms the set without it (a row like its own taking back, ProcessHandoverAtBlockEnd): it joins again only
// with a declaration made in a later block: one made in the leave's own block is ended with it (the coordinator's ruling on
// the second reading's M2; SPB70 F1).
Result<std::set<int64_t>> CheckDeadMembers(database::Database& db, const SetRow& current, uint32_t height, uint32_t period);
// The window NextSetAt reads it over: two periods of the set.
uint32_t SeenLiveWindow(const Figures& figures);

// The next set at the end of block `height`, from the set in force `current` (design D7 2.3, with A1, and the
// second reading's H1):
//   m = max(1, floor(n / 3)): at most m leave and at most m join (a replacement counts once: max(r, a) <= m);
//   L, those that leave: the members whose node is no registry node any more, then (rule bridge_reader_check) the
//     members the reader's check shows dead over the period (CheckDeadMembers), then those whose node's declaration no
//     longer holds the member's key (taken back, or another key declared), each group by node id;
//   J, those that join: the eligible nodes (EligibleAt) whose key is not in the set, by participation score (highest
//     first), then the earliest admission to the registry, then node id; a node whose old key stays joins with no
//     second key;
//   r = min(|L|, m), a = min(|J|, m, the room left under bridge_set::kMaxKeys); while the set would be below the
//     floor a leaver stays (r - 1): a dead key stays rather than a set below the floor;
//   no joiner's part is ever needed: the set is formed only when the kept members seen live (BridgeMemberSeenLive,
//     two periods) number at least floor(2n'/3) + 1 of the new set's n' keys, and one more than that when it grows
//     (a > r: one member seen live that then refuses cannot freeze a growing set; so 4 and 5 keys never grow), or
//     when every leaver left the registry and no more join than leave (then the members that can still sign are all
//     kept and reach both sides' two thirds whenever the set in force can still pay); otherwise one joiner fewer,
//     then one leaver fewer;
//   A1 (the contract's reliance C9): a set whose keys add up to the sum of the set in force under another root is
//     never formed (the contract would refuse it for good, and every later set with it): the last joiner is left
//     out and the next one tried in its place, or with none the last leaver stays, until the sum differs; the same
//     for keys that add up to the point at infinity. `lines` says each.
// No set when nothing changes.
struct NextSet {
    std::optional<bridge_set::Set> set;
    uint32_t leaving = 0, joining = 0;
    std::vector<std::string> lines;
    std::vector<int64_t> left_for_check;   // the leavers that leave because the reader's check shows them dead
};
Result<NextSet> NextSetAt(database::Database& db, const SetRow& current, uint32_t height, const Figures& figures);

// The contract's KeySet of a set row (its sum in the contract's 128 bytes); no value when the row has no members,
// no guardian or a sum that is no point.
std::optional<bridge_set::KeySet> KeySetOf(const SetRow& row);

struct SetPartRow {
    bridge_set::Key key{};
    bridge_set::Part part{};
    uint32_t block_height = 0;
};
// The stored handover parts of `epoch` at or below `as_of`, by key.
Result<std::vector<SetPartRow>> SetParts(database::Database& db, const std::string& chain, uint64_t epoch, uint32_t as_of);

// The handover to `epoch` (1 or more) as the chain holds it at `as_of`: the incoming set (formed or in force), the
// outgoing one (epoch - 1 in force), the digest both sign, the parts stored, and how many of each side's keys have one.
struct Handover {
    bool found = false;                  // a set of `epoch` that is formed or in force exists at as_of
    SetRow outgoing, incoming;
    bridge_set::KeySet key_set;          // the incoming set as the contract takes it
    bridge_set::Hash32 digest{};         // the contract's keySetDigest of key_set
    std::vector<SetPartRow> parts;
    uint32_t outgoing_parts = 0, incoming_parts = 0;   // keys of each side with a part stored
    uint32_t outgoing_needed = 0, incoming_needed = 0; // T(n) of each side
    uint32_t parts_from = 0;             // the first block that can store a part (more than max_rollback_height above formed_height)
    bool Enough() const { return found && outgoing_parts >= outgoing_needed && incoming_parts >= incoming_needed; }
};
Result<Handover> HandoverOf(const AccountState& accounts, uint64_t epoch, uint32_t as_of);
// The call data of the handover, changeKeySet(...), built from the stored parts; no value until both sides have
// more than two thirds.
std::optional<bridge_set::Bytes> HandoverCalldata(const Handover& handover);

// ---------------------------------------------------------------------------------------------------------------
// Rule bridge_opens_by_vote: the chain learns the custody contract from one event id, ZBOPEN3:ethereum:<custody>,
// whose value the release authority names (from its own account, paying the fee) and more than two thirds of the
// provisional set confirm (each a fee-free duty, after its keeper read the deployment on Ethereum). The votes are
// oracle attestations; the block where both exist and every check holds writes the bridge: bridge_chain, the coins
// (token and bridge_coin rows), the set in force, the event's once-only result.
// ---------------------------------------------------------------------------------------------------------------
// The members of `set` that count at `as_of`: counted registry nodes there. Their attester accounts (the node's own
// key account as the registry names it at `as_of`), in the set's order of places; a member that does not count is
// left out. `places` (when given) receives the place of each account.
Result<std::vector<std::vector<uint8_t>>> CountingMembers(database::Database& db, const SetRow& set, uint32_t as_of,
                                                          std::vector<uint32_t>* places = nullptr,
                                                          std::vector<int64_t>* node_ids = nullptr);

// Rules bridge_asset_names and bridge_coin_symbol_kept (bundle 700, D219): a bridge coin carries its asset's own name
// (ETH, USDC, USDT), and that name is no user token's. Why IssueToken does not take `symbol` (compared in upper case):
// a coin of the bridge holds it (table bridge_coin), or, from rule bridge_coin_listed_by_vote, the bridge nodes vote a
// listing under it (a vote stored in the period of `height` or the one before). Empty when the bridge keeps no such
// name. The compiled well-known list and the Z names stay refused by their own checks.
Result<std::string> SymbolKeptByBridge(database::Database& db, const std::string& symbol, uint32_t height);

// Rule bridge_opening_figures_checked (bundle 700): from its height each coin of an opening value also passes the genesis
// builder's check of a bridge coin's figures (bridge_v2::CoinFigureProblems), after the coin's other checks; an opening
// that fails it is refused as the other problems below refuse one: it does not open, its votes count for nothing, the
// block is valid. An opening recorded before the height is never judged again.
constexpr char kOpeningFiguresRule[] = "bridge_opening_figures_checked";
// Why the opening value `value` for custody `custody` cannot open the bridge whatever the votes: empty when the
// state allows it. The checks of the block that do not depend on who voted (the set's root and number, the floor,
// the addresses, the coins).
Result<std::string> OpeningValueProblem(AccountState& accounts, const bridge_v2::Address& custody,
                                        const bridge_v2::OpeningValue& value, uint32_t height);

struct OpeningView {
    std::string event_id;
    bool authority_named = false;    // the authority's live row inside the window
    std::string value;               // the value it names
    uint32_t votes = 0;              // counting members with a live vote for that value inside the window
    uint32_t needed = 0;             // T(n)
    uint32_t keys = 0;               // n
    std::string problem;             // why it does not open now; empty when it would
};
// Every opening event the authority names inside the window, as the block at `height` judges it (reading the
// registry as of height - 1 and the set as of `height`), in event-id order.
Result<std::vector<OpeningView>> OpeningViews(AccountState& accounts, uint32_t height);

// The end of block `height` under rule bridge_opens_by_vote: while no bridge to ethereum is open, the first
// opening event (in id order) that the authority names, T(n) counting members confirm and every check allows
// opens the bridge. Returns the lines to log. An error is a storage fault.
Result<std::vector<std::string>> ProcessOpeningAtBlockEnd(AccountState& accounts, uint32_t height);

// ---------------------------------------------------------------------------------------------------------------
// Rule bridge_set_votes_deposits: a deposit is voted by the set, not by the whole registry.
// ---------------------------------------------------------------------------------------------------------------
// Who tallies the deposits of `chain` in the block at `block_height`: the set in force at the block before, its
// counting members there (their attester accounts), and the two figures the tally needs: T(n) and n.
struct DepositVoters {
    bool set_in_force = false;
    uint64_t epoch = 0;
    uint32_t keys = 0;                               // n: every key of the set ("every node" mints at once)
    uint32_t needed = 0;                             // T(n)
    std::vector<std::vector<uint8_t>> authorized;    // the counting members
    bool Stalled() const { return set_in_force && authorized.size() < needed; }
};
Result<DepositVoters> DepositVotersAt(database::Database& db, const std::string& chain, uint32_t block_height);
// Whether `event_id` is a version-2 deposit vote under the rule at `block_height` (admission's mirror asks then).
bool DepositVoteJudgedAt(const std::string& event_id, uint32_t block_height);
// Why a deposit vote from `sender` stores nothing in the block at `block_height`; empty when it is stored.
Result<std::string> DepositVoteProblem(database::Database& db, const std::vector<uint8_t>& sender, const std::string& event_id,
                                       uint32_t block_height);

// ---------------------------------------------------------------------------------------------------------------
// Rule bridge_payout_parts: a payout is signed by parts. Each counting member of the set in force sends its part
// of the contract's release digest (ZBREL3:ethereum:<request key>, value the part); the chain stores a part only
// after it checked it against the sender's own key in the set, and burns the release at the end of the block
// where the stored parts of keys of the set number more than two thirds of the set's keys. The chain adds nothing:
// the sum of the parts is made by whoever sends the payout to the contract (bridge_set::BuildPayout).
// ---------------------------------------------------------------------------------------------------------------
struct ReleasePart {
    bridge_set::Key key{};
    int64_t node_id = 0;
    bridge_set::Part part{};
    uint32_t block_height = 0;
};
// Every stored part of the release, by key.
Result<std::vector<ReleasePart>> ReleaseParts(database::Database& db, const bridge_set::Hash32& request_key);

// A release as the custody contract takes it, with the digest a part signs. `found` false when the chain holds no
// such release or its chain's bridge is not open.
struct SignedRelease {
    bool found = false;
    bridge_set::Domain domain;
    bridge_set::Release release;       // id, token, recipient, amount (what the contract pays), gas share
    bridge_set::Hash32 digest{};
};
Result<SignedRelease> ReleaseToSign(const AccountState& accounts, const bridge_set::Hash32& request_key);
// The pairings a ZBREL3's judgement has run on this process (the executor asks the judgement twice, the problem and
// then the write: the second asks the same key, digest and part and reuses the first answer). For the tests.
uint64_t PartPairingsForTest();

// The end of block `height` under rule bridge_payout_parts: every pending release with a stored part is counted
// against the set in force at the block before; with T(n) parts of the set's keys it is burned and signed (the
// fee's nodes are those of the counted parts, in the set's order of places). Nothing is burned while fewer
// members count than are needed. Returns the request keys signed in this block; `lines`: what to log.
Result<std::vector<bridge_set::Hash32>> ProcessPayoutsAtBlockEnd(AccountState& accounts, uint32_t height,
                                                                std::vector<std::string>* lines = nullptr);

}  // namespace bridge_set_state
}  // namespace transaction
}  // namespace zoobc
