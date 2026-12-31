// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Rule escrow_approved_by_fact (bundle 700, owner decisions D137 on D133): an escrow approved by a fact the chain proves.
//
// ApproveEscrowWhen (68), sent by an escrow's approver (the account that may approve it by hand): "approve this escrow when
// this fact is proved". Body, little-endian, exactly:
//   escrow_hash(32: the escrowed transaction's full hash, as ApprovalEscrow names it) | until_height(u32) | fact(u8) | fields
//   fact 1, a height reached:            height(u32)
//   fact 2, an event decided with X:     id_len(u8, 1-128) | id (printable ASCII) | value_len(u8, 0-128) | value (printable)
//                                        (any oracle event: a generic one, an outside source's round ZBSRC1:..., rule
//                                        outside_sources)
//   fact 3, an app decided:              app_id(i64) | winner_len(u8) | winner (an account address; length 0 = a draw)
//   fact 4, a payment of at least X:     token_id(i64, 0 = ZBC) | min_amount(i64, > 0) | from_len(u8) | from | to_len(u8) | to
//   fact 5, another escrow approved:     escrow_hash(32) of that escrow's transaction (sequences as chains)
// No recipient, no escrow part (the escrow table leaves the kind out). until_height is the last block the trigger waits in,
// above the block that carries it and at most VOUCHER_MAX_LIFETIME_BLOCKS (a year) past it.
//
// State: table escrow_trigger, one row per version (block_height, latest), keyed by the escrow's id; one trigger waits on an
// escrow at a time. Status 0 waiting, 1 met (a payment was seen; it waits for its turn), 2 approved (the approval was applied,
// whatever the escrowed effect did), 3 ended (its life is over, the escrow is no longer pending, or the fact can no longer be
// the one it waits for).
//
// The fee: the size floor, plus the rent of a kRecordBytes record for every block from the carrying block to until_height,
// paid at once to the longevity pool (the voucher's rule: nothing comes back when it fires early).
//
// Facts 2, 3 and 5 name an object (an event, an app, another escrow). The trigger is set only while that object is live (an
// event undecided, or decided with the value waited for, which sets the trigger met at once; an app open or active; the
// other escrow pending): a trigger on an object already finished is a paid no-op. The object's end is judged in the block
// in which it ends, never later from its row (a snapshot leaves a finished escrow out, and a finished app once its payout
// window has passed, so a node restored from one could not read what a node that applied the blocks still holds).
//
// The block step (BlockService, after the stop orders, before the periodic steps; TransactionExecutor::FireEscrowTriggers):
//   1. marks, at most kMarksPerBlock in all, in this order (the ends b-d go through the settlement queue, Settle below:
//      queued with what the object ended as, settled oldest first; what the marks leave is carried to the next block and
//      settled first there, before its payments; an end is never lost):
//      0. the queue's entries carried from earlier blocks;
//      a. the payments of this block's transactions (a SendZBC or a TransferToken without an escrow part, each entry of a
//         SendZBCBatch or a TransferTokenBatch, sent as a transaction of the block, not inside a MultiSignature nor applied
//         by an approval; from = the account that paid, to = the account credited: a group member's address counts as its
//         group, AccountState::BalanceHolder) set the waiting payment triggers they meet to met, in the block's order;
//      b. every escrow whose newest row was written in this block with a status other than pending (approved, rejected,
//         expired, declined, not applied): the trigger on that escrow itself ends (code 1), and the waiting fact-5
//         triggers on it are set met when it was approved, ended (code 7) otherwise, by escrow id;
//      c. every app whose newest row, written in this block or the one before, is finished or cancelled: its waiting
//         fact-3 triggers are set met when the winner is the one waited for (none for a draw), ended otherwise, by app id;
//      d. every oracle event decided (resolved_height) in this block or the one before: its waiting fact-2 triggers are
//         set met when the decided value is the one waited for, ended (code 3) otherwise, by event id;
//      e. the block's own height, when a waiting fact-1 trigger names it: its waiting fact-1 triggers are set met (ended,
//         code 2, when the height lies past the trigger's life), by made_height then escrow id;
//   2. the triggers due at this block: met ones and waiting ones whose until_height has passed (each read by its own
//      index: a block does not read the triggers that are not due), in one order
//      (the height the trigger was made, then the escrow's id), at most kMarksPerBlock read; each is approved (met, or its
//      height reached), or ended (its life over; its own escrow no longer pending or not held), within kUnitsPerBlock
//      units a block: each approval counts one, plus its effect's actions, plus the split shares its credits name. What the
//      budget leaves waits for the next block in the same order. A met trigger is judged by the height it was met, so it
//      never ends for its life after it; a waiting one whose fact is true (FactTrue: its end or its height still in the
//      queue) is passed over, the queue sets it met or ends it. An approval is the approver's ApprovalEscrow without a fee, applied by the same
//      executor (TransactionExecutor::ExecuteApprovalEscrow), its ledger rows naming the trigger's transaction;
//   3. the escrows the step's approvals ended (their own, and any an approval's effect ended: an escrowed approval approves
//      another) are queued and settled as in 1b, within what the marks leave (their waiters approved in the next block).
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "zoobc/common/result.h"
#include "zoobc/database/database.h"

namespace zoobc {
namespace transaction {
namespace escrow_trigger {

constexpr const char* kRule = "escrow_approved_by_fact";

enum class Fact : uint8_t { Height = 1, Event = 2, App = 3, Payment = 4, Escrow = 5 };
enum class Status : int32_t { Waiting = 0, Met = 1, Approved = 2, Ended = 3 };
// Why a trigger ended (status 3): a code in the state, never words (a release that rewords a message must not change
// the state a snapshot carries); EndText gives the words.
enum class End : int32_t {
    None = 0,
    NotPending = 1,          // its escrow is no longer pending (approved or rejected by hand, timed out, gone)
    LifeOver = 2,            // until_height passed
    OtherValue = 3,          // fact 2: the event was decided with another value
    AppCancelled = 4,        // fact 3: the app was cancelled
    AppWon = 5,              // fact 3, a draw waited for: the app was won
    AppOtherWinner = 6,      // fact 3: the app was decided otherwise
    OtherNotApproved = 7,    // fact 5: the other escrow ended without being approved
    NotHeld = 8,             // the escrowed transaction is not held (or not the one named)
    NotStated = 9,           // the escrowed transaction's effect cannot be stated
    NotApplied = 10,         // the approval was a no-op or was refused at its turn
    FactLate = 11,           // its fact came true in a block in which its escrow was already due (past its timeout)
};
const char* EndText(End e);

constexpr size_t kHashBytes = 32;
constexpr size_t kMaxEventIdBytes = 128;
constexpr size_t kMaxValueBytes = 128;
constexpr size_t kMaxAddressBytes = 64;
// The record the rent is priced on (the row with its longest event id and value).
constexpr uint64_t kRecordBytes = 384;
// The block step's limits: payment triggers marked met, and the units of the approvals it applies.
constexpr size_t kMarksPerBlock = 2000;
constexpr uint64_t kUnitsPerBlock = 200;

struct Body {
    std::vector<uint8_t> escrow_hash;   // 32
    int64_t escrow_id = 0;              // derived: the first 8 bytes of escrow_hash, little-endian (the escrow's key)
    uint32_t until_height = 0;
    Fact fact = Fact::Height;
    uint32_t height = 0;                // fact 1
    std::string event_id, event_value;  // fact 2
    int64_t app_id = 0;                 // fact 3
    std::vector<uint8_t> winner;        // fact 3 (empty: a draw)
    int64_t token_id = 0;               // fact 4
    int64_t min_amount = 0;             // fact 4
    std::vector<uint8_t> from, to;      // fact 4
    std::vector<uint8_t> other_hash;    // fact 5 (32)
    int64_t other_id = 0;               // fact 5, derived
};

// The body as the rule allows it, judged on its bytes alone (the same answer at admission and in a block), or the words
// refusing it. The addresses are judged by their shape (AccountState::ValidateAccountAddressBytes).
Result<Body> Parse(const std::vector<uint8_t>& body, uint32_t at_height);
std::vector<uint8_t> Encode(const Body& body);
// The id an escrow is keyed by, from its transaction's hash (the first 8 bytes, little-endian).
int64_t IdOfHash(const std::vector<uint8_t>& hash);
const char* FactName(Fact f);
const char* StatusName(Status s);

struct Row {
    int64_t escrow_id = 0;
    int64_t trigger_tx_id = 0;          // the ApproveEscrowWhen that set it
    std::vector<uint8_t> approver;      // its sender
    Body body;                          // the fact (addresses in their canonical form)
    uint32_t made_height = 0;
    uint32_t met_height = 0;            // fact 4: the block whose payment met it
    uint32_t done_height = 0;           // approved or ended at
    End end = End::None;                // why it ended (status 3)
    Status status = Status::Waiting;
    uint32_t block_height = 0;          // this version's
};

// The table (Blockchain::Initialize): every node creates it, empty until the rule; it travels in a snapshot from the rule.
Result<void> EnsureTable(database::Database& db);
Result<std::optional<Row>> Newest(database::Database& db, int64_t escrow_id);
Result<void> Write(database::Database& db, const Row& row, uint32_t block_height);
// The waiting payment triggers one payment meets, in the step's order, at most `limit`.
Result<std::vector<Row>> WaitingPaymentsMet(database::Database& db, const std::vector<uint8_t>& from, const std::vector<uint8_t>& to,
                                            int64_t token_id, int64_t amount, uint32_t at_height, size_t limit);
// The triggers due at `at_height` (met; waiting with until_height below it; waiting fact 1 with its height reached), in the
// step's order, at most `limit`; each part read by its own index.
Result<std::vector<Row>> Judgeable(database::Database& db, uint32_t at_height, size_t limit);
// The waiting (status 0) triggers on one object, by made_height then escrow id, at most `limit`: fact 5 on another escrow,
// fact 3 on an app, fact 2 on an event.
Result<std::vector<Row>> WaitingOnEscrow(database::Database& db, int64_t other_id, size_t limit);
Result<std::vector<Row>> WaitingOnApp(database::Database& db, int64_t app_id, size_t limit);
Result<std::vector<Row>> WaitingOnEvent(database::Database& db, const std::string& event_id, size_t limit);
// The waiting fact-1 triggers naming `height`, in the step's order, at most `limit`.
Result<std::vector<Row>> WaitingOnHeight(database::Database& db, uint32_t height, size_t limit);

// The settlements still to make (second re-reading N1): an escrow, an app or an event that ended in a block is queued in the
// state with what it ended as, and its triggers are settled from the queue, the oldest entries first, within the block's
// marks; what the marks leave is carried to the next block and settled first there, never lost (no later block reads
// the object's own row). Table escrow_trigger_settle, versioned, keyed by `key` ("e:<escrow id>", "a:<app id>",
// "v:<event id>", "h:<height>": a height is an object that ends in the block of that height). Each entry keeps the clock of
// the block that queued it (`queued_clock`, the clock that block's steps judged what is due by), so a trigger the marks
// carry to a later block is judged late or in time on the block that made its fact true, never on the block that settles
// it. An entry is queued only when a trigger waits on the object (or, for an escrow, is set on it), and it
// is DONE (a version of status 1) in the block in which nothing of it waits any more: a finished object of the table
// (transaction/finished_rows.h), which a snapshot of that height or later leaves out and the prune forgets below its
// floor, so only an entry the marks carried is in a snapshot (usually none), and the snapshot of a height is the same
// bytes whenever it is read (the triggers' reading, L7). A pop takes the done version away as any version above it.
// Every read of the queue counts a done entry as an absent one.
enum class SettleKind : int32_t { Escrow = 1, App = 2, Event = 3, Height = 4 };
struct Settle {
    std::string key;
    SettleKind kind = SettleKind::Escrow;
    int64_t object_id = 0;              // the escrow's or the app's id, or the height
    std::string event_id;               // the event's
    int32_t outcome = 0;                // the escrow's status, or the app's (2 finished, 3 cancelled)
    std::vector<uint8_t> winner;        // the app's winner, canonical (empty: a draw, or cancelled)
    std::string value;                  // the event's decided value
    uint32_t queued_height = 0;
    int64_t queued_clock = 0;           // the clock of the block that queued it (what was due then)
    int32_t status = 0;                 // 0 queued, 1 done (finished: nothing of it waits any more)
    uint32_t block_height = 0;
};
std::string SettleKey(SettleKind kind, int64_t object_id, const std::string& event_id);
Result<std::optional<Settle>> SettleNewest(database::Database& db, const std::string& key);
Result<void> SettleWrite(database::Database& db, const Settle& s, uint32_t block_height);
// The queued entries, the oldest first (queued_height, then key), at most `limit`.
Result<std::vector<Settle>> SettleQueued(database::Database& db, size_t limit);

// A due approval is never beaten by the timeout (the same rule; the second reading's T1): an escrow whose trigger's fact
// is true is not ended by time (its timeout, the prune horizon) while the approval waits behind the block's budget; it is
// approved when the triggers' turn reaches it, however many blocks later. ONE function says "the fact is true", read from
// the state alone, so the same on a node that ran the chain, after a rollback and on a node joined from a snapshot:
//   FactTrue(trigger, B) = the chain knew the fact before block B's own step ran:
//     any fact, status met        the marks set it met in an earlier block (a payment in its block; an end, when settled);
//     fact 1, waiting             its height lies inside its life and below B (true from the block of that height, whose
//                                 entry "h:<height>" the marks settle; the row says it);
//     facts 2, 3, 5, waiting      its object's end is in the settlement queue, not done, with the outcome waited for (the
//                                 entry is written in the block the object ended, whatever the marks left: so the 2,000
//                                 marks a block can make a mark late, never the fact);
//     fact 4, waiting             never (a payment is marked in its own block or not at all).
//   Holds(escrow, B) = FactTrue of the escrow's waiting or met trigger, false when it has none.
// The block's order: the expiry sweep first (it asks Holds(·, B): what was true by the end of block B - 1), then the
// transactions, then this step (marks, then the approvals within the budget). So a fact is in time when the escrow was
// not yet due in the block that made the fact true; a fact that becomes true in the block whose sweep finds the escrow
// due is late, and the escrow expires as before. The sweep takes at most 2,000 escrows a block (rule block_step_caps):
// one it has not reached is due and still pending. A fact that becomes true in a block in which the escrow is already due
// ENDS the trigger (End::FactLate) instead of setting it met: judged on the block that made the fact true (a payment's
// block; for an end or a height, the block that queued its entry, whose height and clock the entry keeps), of the state
// alone (TransactionExecutor::FireEscrowTriggers), in whichever block the marks reach the trigger.
// By hand: past its timeout no transaction acts on an escrow, held or not (the approver's reject and approve, the
// recipient's decline and an ApproveEscrowWhen are paid no-ops); before it the approver keeps its hand.
// HeldSql(B) is the same statement for the sweep's selection (the met and the height cases: whole numbers only), so an
// escrow held by a met trigger or by a height takes none of the sweep's 2,000 places. The queued case is asked row by
// row (Holds) AFTER the selection: such an escrow is selected among the 2,000 and then skipped, so more than 2,000 of
// them with the earliest timeouts leave no place to any other escrow in that block (refunds late, nothing lost).
Result<bool> FactTrue(database::Database& db, const Row& trigger, uint32_t block_height);
Result<bool> Holds(database::Database& db, int64_t escrow_id, uint32_t block_height);
std::string HeldSql(uint32_t block_height);

}  // namespace escrow_trigger
}  // namespace transaction
}  // namespace zoobc
