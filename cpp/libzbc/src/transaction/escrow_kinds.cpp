// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "zoobc/transaction/escrow_kinds.h"

#include <atomic>
#include <map>
#include <mutex>
#include <string>

#include "zoobc/consensus/rule_activation.h"
#include "zoobc/transaction/batch_rules.h"
#include "zoobc/util/transaction_util.h"

namespace zoobc {
namespace transaction {
namespace escrow_kinds {

namespace {
std::mutex& offMutex() { static std::mutex m; return m; }
std::map<uint32_t, const char*>& offOverrides() { static std::map<uint32_t, const char*> m; return m; }
std::atomic<bool>& anyOverride() { static std::atomic<bool> any{false}; return any; }   // the node never sets one

Row deferred(uint8_t holds, bool state, const char* why, uint8_t extra = kNoExtra) {
    return Row{Mode::Deferred, extra, why, nullptr, holds, state};
}
Row bespoke(uint8_t holds, const char* why) { return Row{Mode::Bespoke, kNoExtra, why, nullptr, holds, false}; }
Row leftOut(const char* why) { return Row{Mode::LeftOut, kNoExtra, why, nullptr}; }

// The table. No default: every TransactionType has its row (-Werror=switch, src/transaction/CMakeLists.txt).
Row rowOf(TransactionType type) {
    switch (type) {
        case TransactionType::Empty:
            return leftOut("nothing to apply: its whole action is its own row and message, public in its block");
        case TransactionType::SendZBC:
            return bespoke(kHoldsZbc, "its own escrow: the amount is held and the approval credits the recipient");
        case TransactionType::NodeRegistration:
            return leftOut("the proof of ownership it carries lasts 720 blocks, and a MultiSignature already gives an approved registration");
        case TransactionType::SetupAccountDataset:
            return deferred(kHoldsNothing, false, "holds nothing; the approval writes the dataset entry");
        case TransactionType::ApprovalEscrow:
            return deferred(kHoldsNothing, false, "holds nothing; the approval of this approval settles the escrow it names (a chain, at most 4 links)");
        case TransactionType::MultiSignature:
            return leftOut("its effect spends the multisig account's balance, which its sender cannot hold; its signatures already "
                           "defer the action, and its inner SendZBC carries the escrow form");
        case TransactionType::LiquidPayment:
            return deferred(kHoldsZbc | kHoldsToken, false, "holds the streamed amount (ZBC or the token); the stream starts in the approval's block; the fee is paid in ZBC",
                            kZbcFee);
        case TransactionType::FeeVoteCommitment:
            return leftOut("a fee-free duty of a registry node bound to its vote phase");
        case TransactionType::DFSCreateFile:
            return deferred(kHoldsNothing, false, "holds nothing; the approval creates the file record (the content is public in the escrowed transaction's block)");
        case TransactionType::AddPrepaidStorage:
            return deferred(kHoldsZbc, false, "holds the amount; the approval moves it to prepaid storage");
        case TransactionType::IssueToken:
            return deferred(kHoldsZbc, false, "holds the backing and the survival payment; the approval issues the token under the escrowed transaction's id");
        case TransactionType::TransferToken:
            return bespoke(kHoldsToken, "its own escrow: the units are held and the approval credits the recipient");
        case TransactionType::MintToken:
            return deferred(kHoldsZbc, true, "holds the backing on the escrowed transaction's state and the survival payment; a backing risen since is more than held: not applied");
        case TransactionType::BurnToken:
            return deferred(kHoldsZbc | kHoldsToken, false, "holds the units burned and the survival payment");
        case TransactionType::FinanceToken:
            return deferred(kHoldsZbc, false, "holds the finance amount, once");
        case TransactionType::CreateTrigger:
            return deferred(kHoldsZbc, false, "holds the locked amount; the fire height must still be ahead at the approval");
        case TransactionType::CancelTrigger:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::AttestEvent:
            return leftOut("a registry node's attestation: its meaning is its block");
        case TransactionType::CreateSwapOffer:
            return deferred(kHoldsZbc | kHoldsToken, false, "holds the give side (ZBC or the token)");
        case TransactionType::AcceptSwapOffer:
            return deferred(kHoldsZbc | kHoldsToken, false, "holds the want side as the body states it (ZBC or the token)");
        case TransactionType::CancelSwapOffer:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::CreateMarket:
            return deferred(kHoldsZbc, true, "holds the market creation cost read at the escrowed transaction; a cost voted up since is more than held: not applied");
        case TransactionType::PlaceOrder:
            return deferred(kHoldsZbc | kHoldsToken, true, "holds the order's collateral (quote at its price for a buy, the base for a sell); placed on the approval's book; "
                            "the market's share of the fee is fed by the escrowed transaction");
        case TransactionType::CancelOrder:
            return deferred(kHoldsNothing, false, "holds nothing; the market's share of the fee is fed by the escrowed transaction");
        case TransactionType::CreateApp:
            return deferred(kHoldsZbc | kHoldsToken, false, "holds the stake (ZBC or the token)");
        case TransactionType::JoinApp:
            return deferred(kHoldsZbc | kHoldsToken, true, "holds the app's stake as the escrowed transaction's state has it");
        case TransactionType::AppMove:
            return deferred(kHoldsNothing, false, "holds nothing; the move is judged on the board of the approval's block");
        case TransactionType::ResignApp:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::ClaimAppTimeout:
            return deferred(kHoldsNothing, false, "holds nothing; the timeout is judged at the approval");
        case TransactionType::ScheduledTransfer:
            return deferred(kHoldsZbc | kHoldsToken, false, "a pre-locked schedule holds every fire (ZBC or the token); a pull schedule holds nothing; the first fire counts from the approval's block");
        case TransactionType::CancelSchedule:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::ReassignSchedule:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::RegisterRelease:
            return leftOut("release governance: an approver would decide when a binary becomes the chain's");
        case TransactionType::ReleaseAuthorityPropose:
            return leftOut("release governance; the hand-off is already two-party (propose, then accept)");
        case TransactionType::ReleaseAuthorityAccept:
            return leftOut("release governance: the pending authority's accept is itself the approval");
        case TransactionType::RevokeRelease:
            return leftOut("release governance: a revocation of a bad build must not wait for anyone");
        case TransactionType::RegisterGateway:
            return deferred(kHoldsZbc, true, "holds the registration cost read at the escrowed transaction; a cost voted up since is more than held: not applied");
        case TransactionType::GatewayHeartbeat:
            return leftOut("bound to its block: a tip-fresh reference-block hash");
        case TransactionType::UnregisterGateway:
            return deferred(kHoldsNothing, false, "holds nothing; the stake comes back at the approval");
        case TransactionType::SettleApp:
            return deferred(kHoldsNothing, false, "holds nothing; the moves it carries are counted by the approval's stated size");
        case TransactionType::StoreFile:
            return deferred(kHoldsZbc, false, "holds the rent deposit");
        case TransactionType::SubmitStorageProof:
            return leftOut("retired, and a fee-free duty bound to its epoch");
        case TransactionType::TransferDataset:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::SetDatasetPolicy:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::AcceptDataset:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::DeleteDataset:
            return deferred(kHoldsNothing, false, "holds nothing; the vote is counted at the approval");
        case TransactionType::RegisterArchival:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::UnregisterArchival:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::RegisterRelay:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::UnregisterRelay:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::SetTransactPolicy:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::SetConsensusParam:
            return leftOut("a registry node's duty vote counted per cycle");
        case TransactionType::FundLongevity:
            return deferred(kHoldsZbc, false, "holds the deposit; the target must still have its row at the approval");
        case TransactionType::CancelLongevity:
            return leftOut("retired (survival_field)");
        case TransactionType::CloseLongevity:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::FundStoredFile:
            return deferred(kHoldsZbc, false, "holds the amount; the file must still be active at the approval");
        case TransactionType::SetSplitPolicy:
            return deferred(kHoldsNothing, false, "holds nothing; the policy applies to credits after the approval");
        case TransactionType::LinkAccount:
            return leftOut("it changes who may spend for whom, where block assembly cannot see it, and its consent is valid for a few blocks only");
        case TransactionType::UnlinkAccount:
            return leftOut("it changes who may spend for whom, where block assembly cannot see it");
        case TransactionType::SetMemberPermissions:
            return leftOut("it changes who may spend for whom, where block assembly cannot see it");
        case TransactionType::TransferGroupControl:
            return leftOut("it changes who may spend for whom, where block assembly cannot see it, and its consent is valid for a few blocks only");
        case TransactionType::EquivocationReport:
            return leftOut("a fee-free duty judged at its height");
        case TransactionType::RollCall:
            return leftOut("valid only in the chain's first blocks");
        case TransactionType::SpineEquivocationReport:
            return leftOut("a fee-free duty, once per node per spine height");
        case TransactionType::CreateVoucher:
            return leftOut("a voucher is itself a hold with an end: an escrow on its creation would hold the hold");
        case TransactionType::ClaimVoucher:
            return leftOut("its sender is a one-time claim key that holds nothing to pay a commission or rent, and its receiver is paid at once");
        case TransactionType::SetBlockLines:
            return leftOut("the account's own lines, written at once: held for an approval they would judge what arrives meanwhile by the old lines");
        case TransactionType::ExtendVoucher:
            return leftOut("it buys a waiting voucher time before its end: held for an approval, the voucher could end first");
        case TransactionType::OfferReplyAllowance:
            return leftOut("an allowance is itself a hold with an end: an escrow on its offer would hold the hold");
        case TransactionType::AllowanceReply:
            return leftOut("its fee comes from the allowance, and its sender may hold nothing to pay a commission or rent");
        case TransactionType::ApproveEscrowWhen:
            return leftOut("it is itself an approval waiting on a fact (rule escrow_approved_by_fact): a second wait on it would hold the hold");
        case TransactionType::DeclareSource:
            return leftOut("its rounds start at a height it names: held for an approval, its first rounds could pass before it is declared");
        case TransactionType::QueueAttendance:
            return leftOut("bound to a block at most 120 blocks old; its fee comes from the stake");
        case TransactionType::NodeRegistrationUpdate:
            return leftOut("the proof of ownership a new key carries lasts 720 blocks, and a MultiSignature already gives an approved update");
        case TransactionType::RemoveAccountDataset:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::LiquidPaymentStop:
            return deferred(kHoldsNothing, false, "holds nothing; the stream is cut at the approval's block");
        case TransactionType::FeeVoteReveal:
            return leftOut("a duty bound to its reveal phase");
        case TransactionType::EscrowRequest:
            return deferred(kHoldsNothing, false, "holds nothing; the request is created at the approval, its expiry counted from there");
        case TransactionType::PlaceStopOrder:
            return deferred(kHoldsZbc | kHoldsToken, true, "holds what the same order holds; the market's share of the fee is fed by the escrowed transaction");
        case TransactionType::DeclineEscrowRequest:
            return deferred(kHoldsNothing, false, "holds nothing; the decline applies at the approval if its target is still pending");
        case TransactionType::RemoveNodeRegistration:
            return deferred(kHoldsNothing, false, "holds nothing; the stake's exit starts at the approval");
        case TransactionType::ClaimNodeRegistration:
            return leftOut("its proof of ownership expires 720 blocks after its cited block, and the claim already waits for its owner's answer");
        case TransactionType::DFSUpdateFile:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::DFSDeleteFile:
            return deferred(kHoldsNothing, false, "holds nothing");
        case TransactionType::SendZBCBatch:
            return deferred(kHoldsZbc, false, "holds the sum of the payments");
        case TransactionType::TransferTokenBatch:
            return deferred(kHoldsToken, false, "holds the units of its one token; escrowed, a batch names one token only", kOneToken);
        case TransactionType::SubmitStorageProofBatch:
            return leftOut("a fee-free duty, one batch per node per epoch");
    }
    return leftOut("not a transaction type");
}
}  // namespace

Row Of(TransactionType type) {
    Row row = rowOf(type);
    if (!anyOverride().load(std::memory_order_acquire)) return row;
    std::lock_guard<std::mutex> lock(offMutex());
    auto it = offOverrides().find(static_cast<uint32_t>(type));
    if (it != offOverrides().end()) row.off_rule = it->second;
    return row;
}

const char* ModeName(Mode mode) {
    switch (mode) {
        case Mode::LeftOut: return "LeftOut";
        case Mode::Bespoke: return "Bespoke";
        case Mode::Deferred: return "Deferred";
    }
    return "LeftOut";
}

bool SwitchedOffAt(TransactionType type, uint32_t height) {
    const Row row = Of(type);
    return row.mode == Mode::Deferred && row.off_rule != nullptr && consensus::RuleClock::Active(row.off_rule, height);
}

bool DeferredAt(TransactionType type, uint32_t height) {
    if (!consensus::RuleClock::Active("escrow_every_kind", height)) return false;
    const Row row = Of(type);
    if (row.mode != Mode::Deferred) return false;
    return !(row.off_rule != nullptr && consensus::RuleClock::Active(row.off_rule, height));
}

bool EscrowableAt(TransactionType type, uint32_t height) {
    const Row row = Of(type);
    if (row.mode == Mode::Bespoke) return true;
    return row.mode == Mode::Deferred && consensus::RuleClock::Active("escrow_every_kind", height);
}

bool EffectFigures(const model::Transaction& escrowed, Figures& out) {
    out = Figures{};
    auto bytes = util::TransactionUtil::GetTransactionBytes(escrowed, true);
    if (bytes.IsErr()) return false;
    uint64_t total = bytes.Value().size();
    uint32_t stated_bytes = 0;
    uint16_t stated_actions = 0;
    if (util::TransactionUtil::StatedEffect(escrowed, stated_bytes, stated_actions)) total += stated_bytes;
    const uint64_t actions = batch::CeilingCount(escrowed);
    if (total > 0xFFFFFFFFull || actions > 0xFFFFull) return false;
    out.bytes = static_cast<uint32_t>(total);
    out.actions = static_cast<uint16_t>(actions);
    return true;
}

ScopedOffRuleForTest::ScopedOffRuleForTest(TransactionType type, const char* off_rule) : type_(type) {
    std::lock_guard<std::mutex> lock(offMutex());
    offOverrides()[static_cast<uint32_t>(type)] = off_rule;
    anyOverride().store(true, std::memory_order_release);
}
ScopedOffRuleForTest::~ScopedOffRuleForTest() {
    std::lock_guard<std::mutex> lock(offMutex());
    offOverrides().erase(static_cast<uint32_t>(type_));
    anyOverride().store(!offOverrides().empty(), std::memory_order_release);
}

namespace {
std::map<uint32_t, std::function<std::string()>>& refusals() { static std::map<uint32_t, std::function<std::string()>> m; return m; }
std::atomic<bool>& anyRefusal() { static std::atomic<bool> any{false}; return any; }   // the node never sets one
}  // namespace

ScopedRefuseEffectForTest::ScopedRefuseEffectForTest(TransactionType type, std::function<std::string()> refuse) : type_(type) {
    std::lock_guard<std::mutex> lock(offMutex());
    refusals()[static_cast<uint32_t>(type)] = std::move(refuse);
    anyRefusal().store(true, std::memory_order_release);
}
ScopedRefuseEffectForTest::~ScopedRefuseEffectForTest() {
    std::lock_guard<std::mutex> lock(offMutex());
    refusals().erase(static_cast<uint32_t>(type_));
    anyRefusal().store(!refusals().empty(), std::memory_order_release);
}
std::string RefusedEffectForTest(TransactionType type) {
    if (!anyRefusal().load(std::memory_order_acquire)) return std::string();
    std::function<std::string()> refuse;
    {
        std::lock_guard<std::mutex> lock(offMutex());
        auto it = refusals().find(static_cast<uint32_t>(type));
        if (it == refusals().end()) return std::string();
        refuse = it->second;
    }
    return refuse ? refuse() : std::string();
}

}  // namespace escrow_kinds
}  // namespace transaction
}  // namespace zoobc
