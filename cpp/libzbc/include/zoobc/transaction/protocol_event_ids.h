// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once

// The event ids the protocol itself defines: a bridge deposit or withdrawal, a release vote, an archive snapshot, and the
// version-2 bridge's deposit votes and confirmations, bridge keys, committee proposals and signatures, and release
// signatures (each a registry node's duty, or a departed seat owner's: rules bridge_committee, bridge_release_signatures).
// Under rule attest_fee_free_protocol_ids_only an AttestEvent naming one of them is a node's fee-free duty (it declares
// exactly zero); any other id is ordinary data and pays at least the fee floor. One list for the validator and for the
// tools that pick an attestation's default fee.

#include <string>

#include "zoobc/common/constants.h"
#include "zoobc/consensus/release_event_ids.h"
#include "zoobc/storage/snapshot_archive.h"

namespace zoobc {
namespace transaction {

// The ids every height defines. What is fee-free at a given block, these and the ids later rules add, is
// transaction/fee_free_attestation.h IsFeeFreeAttestationId (the validator's and the tools' one definition).
inline bool IsProtocolEventId(const std::string& id) {
    for (const char* p : {constants::BRIDGE_DEPOSIT_PREFIX, constants::BRIDGE_WITHDRAWAL_PREFIX,
                          consensus::release_governance::PREFIX, storage::kArchiveEventPrefix,
                          constants::BRIDGE_V2_DEPOSIT_PREFIX, constants::BRIDGE_V2_CONFIRMATION_PREFIX,
                          constants::BRIDGE_V2_KEY_PREFIX, constants::BRIDGE_V2_COMMITTEE_PREFIX, constants::BRIDGE_V2_RELEASE_PREFIX})
        if (id.compare(0, std::string(p).size(), p) == 0) return true;
    return false;
}

}  // namespace transaction
}  // namespace zoobc
