// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once

// Rule attest_fee_free_protocol_ids_only: the event ids whose AttestEvent is a node's fee-free duty (it declares exactly
// zero) at a block, given which rules apply to that block. ONE definition for the chain and its tools: the validator
// (TransactionValidator::DeclaresExactlyZeroFee) asks it with the rule clock of the block, the command-line tools
// (tools/tx_common.h apply_attest_default_fee) with the rule states the node says apply to the next block, or the ones
// stated offline.
//
// It is built FROM each module's own predicate, never beside it: no module's prefix is named here, so an id a module
// adds to its own routing is fee-free in the validator and in the tools at once. Each predicate reads the id and its
// rules only (never the state), and asks a rule only for an id of its own kind:
//   - bridge_set_state::RoutedWith: the version-3 bridge's ids under their rules (declarations, payout parts, the set
//     handover's parts, the guardian's naming, the opening, and through it bridge_coin_vote::RoutedWith: a member's
//     vote of a coin, rule bridge_coin_listed_by_vote);
//   - bridge_check::RoutedWith: a bridge node's answer to the reader check (rule bridge_reader_check);
//   - outside_source::RoutedWith: a round of a declared outside source (rule outside_sources);
//   - IsProtocolEventId: the ids every height defines (protocol_event_ids.h);
//   - storage::PlaceRoutedWith: a place's piece (rule archive_pieces_by_hash).
// The validator's judgement beside it stays its own: an opening or a guardian's naming the release authority sends pays
// by size (IsPaidOpening / bridge_set_state::IsAuthorityNamingAt), so the node may still refuse a zero fee there; a set
// member's vote for the guardian (rule bridge_guardian_voted) is the same id from a node's key, a duty at fee 0.

#include <functional>
#include <string>

#include "zoobc/storage/snapshot_archive.h"
#include "zoobc/transaction/bridge_check.h"
#include "zoobc/transaction/bridge_set_state.h"
#include "zoobc/transaction/outside_source.h"
#include "zoobc/transaction/protocol_event_ids.h"

namespace zoobc {
namespace transaction {

// `active(rule)`: whether that rule applies to the block the attestation goes into.
inline bool IsFeeFreeAttestationId(const std::string& id, const std::function<bool(const char* rule)>& active) {
    return bridge_set_state::RoutedWith(id, active) || bridge_check::RoutedWith(id, active) || outside_source::RoutedWith(id, active) ||
           IsProtocolEventId(id) || storage::PlaceRoutedWith(id, active);
}

}  // namespace transaction
}  // namespace zoobc
