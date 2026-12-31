// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Phase 3 — proof-of-storage. A holder proves it still has a piece by hashing the piece
// bytes together with a fresh, chain-derived nonce it cannot predict in advance. Multiple
// holders of the same piece produce the SAME proof for the same nonce, so honest holders
// agree and a liar/faulty node stands out — the vote runs over the attester quorum. When a
// truthful witness is present (e.g. a rotation's new host that verified the bytes against the
// piece id), its authoritative proof anchors the vote so a colluding majority can't ratify a
// wrong value.
#include <cstdint>
#include <vector>
#include "zoobc/storage/piece.h"
#include "zoobc/common/result.h"

namespace zoobc {
namespace storage {

// Per-round challenge nonce = SHA3-256(block_seed ‖ piece_id ‖ round LE). Unpredictable
// before the block exists, un-precomputable, identical on every node (no issuer needed).
Bytes DeriveChallengeNonce(const Bytes& block_seed, const PieceId& piece_id, uint64_t round);

// A holder's proof of possession: SHA3-256(piece_bytes ‖ nonce). Only a party holding the
// exact bytes can produce the right value for a fresh nonce.
Result<Bytes> ComputeProof(const Bytes& piece_bytes, const Bytes& nonce);

// Ground-truth proof — same value, but only computable by a party whose bytes actually hash
// to piece_id (verified first). Anchors the vote to truth.
Result<Bytes> AuthoritativeProof(const PieceId& piece_id, const Bytes& piece_bytes, const Bytes& nonce);

struct ProofSubmission { Bytes node_id; Bytes proof; };   // empty proof = no submission (silent)

struct ProofVerdict {
    bool confirmed = false;          // >= quorum holders agree on the truth => piece verifiably held
    Bytes agreed_proof;              // the value agreed on (empty if none)
    std::vector<Bytes> honest;       // node_ids that submitted the agreed/authoritative proof
    std::vector<Bytes> faulty;       // node_ids that submitted a DIFFERENT proof (lying/corrupt) -> slashable
    std::vector<Bytes> missing;      // expected holders that submitted nothing -> at risk / repair
};

// Tally holder submissions into a verdict. If `authoritative` is non-empty, truth is that
// value; otherwise truth is the majority (most-agreed) value. `quorum` = agreeing holders
// required to confirm (e.g. oracle_quorum). expected_holders drives the `missing` list.
ProofVerdict TallyProofs(const std::vector<Bytes>& expected_holders,
                         const std::vector<ProofSubmission>& submissions,
                         size_t quorum,
                         const Bytes& authoritative = {});

}  // namespace storage
}  // namespace zoobc
