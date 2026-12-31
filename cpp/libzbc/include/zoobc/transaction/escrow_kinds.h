// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Which kinds of transaction may carry an escrow part, and how (rule escrow_every_kind). THE one place: admission, block
// validation, the executor, the recipient's decline, the API and the wallet all read this table.
//
// An escrow is two transactions, each executed in the block it is in. The first, the escrowed transaction T1, is
// executed by charging its fee, the escrow's commission and rent, writing the escrow record and holding what its effect
// would spend; nothing else of it happens. A later approval T2 applies T1's effect at T2's height, or, when that effect
// can no longer be applied, returns what was held. A rejection, a decline, the timeout and the prune horizon return the
// hold.
//
//   Bespoke   SendZBC and TransferToken: their own escrow (the amount is the hold, the approval credits the recipient),
//             live since before the rule and unchanged by it.
//   Deferred  from rule escrow_every_kind: T1 holds what EffectZbcHold / EffectTokenHold count; T2 applies the effect
//             through the kind's own executor (TransactionExecutor::ApplyDeferredEffect).
//   LeftOut   an escrow part on this kind is refused at every height (the reason is in the row).
//
// The switch in escrow_kinds.cpp has no default and is compiled with -Werror=switch: a new transaction type cannot be
// built without its row.
//
// Switching one row off after activation (a fault found in one kind): give the row an `off_rule`, a rule added to the
// activation table at a future height. From that height an escrow on the kind is refused at admission, a mined one is
// a paid no-op, and a pending escrow of the kind is NotApplied at its approval (the hold back). Nothing else is edited.
#include <cstdint>
#include <functional>
#include <string>
#include "zoobc/common/types.h"
#include "zoobc/model/transaction.h"

namespace zoobc {
namespace transaction {
namespace escrow_kinds {

enum class Mode : uint8_t { LeftOut = 0, Bespoke = 1, Deferred = 2 };

// Extras of a Deferred row.
enum Extra : uint8_t {
    kNoExtra = 0,
    kOneToken = 1,   // the body may name several tokens: escrowed, it may name one only (refused at admission and in a block)
    kZbcFee = 2,     // the plain kind may pay its fee in a token; escrowed, the fee is paid in ZBC at T1
};

// What a row's escrow may hold (a description for the API's table of kinds, GET /api/v1/escrow/kinds; the holds
// themselves are EffectZbcHold and EffectTokenHold): bits, 0 = nothing.
enum Holds : uint8_t {
    kHoldsNothing = 0,
    kHoldsZbc = 1,
    kHoldsToken = 2,
};

struct Row {
    Mode mode = Mode::LeftOut;
    uint8_t extra = kNoExtra;
    const char* why = "";
    const char* off_rule = nullptr;   // the rule that switches this row off from its height (none = never)
    uint8_t holds = kHoldsNothing;    // Holds bits: what the escrow may hold
    // Which asset and how much is read from state (a market, an app, a token, a price) at the escrowed transaction's
    // height; false: the body says it.
    bool holds_read_state = false;
};

// A chain of escrowed approvals (an escrow on an ApprovalEscrow whose target is itself such an escrow ...) is at most
// this many links deep, the escrow at the bottom counted.
constexpr int kMaxChainLinks = 4;

// The row of a kind (the table alone, no height).
Row Of(TransactionType type);
const char* ModeName(Mode mode);

// Under rule escrow_every_kind at `height`: the kind is Deferred and its row is not switched off there.
bool DeferredAt(TransactionType type, uint32_t height);
// The kind is Deferred in the table and its off_rule is in force at `height`.
bool SwitchedOffAt(TransactionType type, uint32_t height);
// The kind may carry an escrow part at `height` at all (Bespoke always; Deferred under the rule; never LeftOut). A
// switched-off row still answers true here: it is refused at admission and a paid no-op in a block, never an invalid
// block (SwitchedOffAt says which).
bool EscrowableAt(TransactionType type, uint32_t height);

// The size of an escrowed transaction's effect as the approval that applies it states it (rule escrow_every_kind): its
// signed bytes, plus, when it is itself a stated approval (a chain), the bytes it states; and what the block's
// transaction ceiling counts for it (batch::CeilingCount, which counts a stated approval's actions with it). False when
// the transaction cannot be serialized or a figure does not fit its field (u32 bytes, u16 actions): such an effect
// cannot be stated, so it is never applied.
struct Figures { uint32_t bytes = 0; uint16_t actions = 0; };
bool EffectFigures(const model::Transaction& escrowed, Figures& out);

// Test seam (design 5.4 shown by a test): while alive, the row of `type` carries `off_rule`. Never used by the node.
class ScopedOffRuleForTest {
public:
    ScopedOffRuleForTest(TransactionType type, const char* off_rule);
    ~ScopedOffRuleForTest();
    ScopedOffRuleForTest(const ScopedOffRuleForTest&) = delete;
    ScopedOffRuleForTest& operator=(const ScopedOffRuleForTest&) = delete;
private:
    TransactionType type_;
};

// Test seam (the executor's in-memory state after an effect that ran and was rolled back, shown by a test where no
// natural refusal exists after the kind's executor has written its state): while alive, after an approval's effect of
// `type` has run, `refuse` is called (a test may read the node's caches there, as another thread of the node may) and a
// non-empty answer refuses the effect, as the outflow measure refuses one, and rolls it back. Never used by the node.
class ScopedRefuseEffectForTest {
public:
    ScopedRefuseEffectForTest(TransactionType type, std::function<std::string()> refuse);
    ~ScopedRefuseEffectForTest();
    ScopedRefuseEffectForTest(const ScopedRefuseEffectForTest&) = delete;
    ScopedRefuseEffectForTest& operator=(const ScopedRefuseEffectForTest&) = delete;
private:
    TransactionType type_;
};
// The refusal a test set for `type` (empty: none; always empty in the node).
std::string RefusedEffectForTest(TransactionType type);

}  // namespace escrow_kinds
}  // namespace transaction
}  // namespace zoobc
