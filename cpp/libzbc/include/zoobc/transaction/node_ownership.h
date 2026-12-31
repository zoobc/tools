// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// The proof that the sender of a NodeRegistration, a node key change or a ClaimNodeRegistration holds the node key
// (release 0.7.2, design section 1):
//
//   proof = message ‖ typed signature       message = account address(type(4) ‖ payload) ‖ block hash(32) ‖ height(4 LE)
//
// signed by the node key under its own domain, so a proof is never another signature of the node. The key is the full key
// the transaction itself brings (a registration, a key change) or the one node_key holds for the hash the transaction
// names (a top-up, a claim); a proof never says which key it is to be checked with.
//
// A proof counts for one account, one key and one chain. The account is in the message and must be the transaction's sender.
// The key: both schemes hash the public key into what they sign (Ed25519 with libsodium's strict checks, ML-DSA's tr), so a
// signature stands under no second key. The chain: the message's block hash must be the hash this chain holds at that height,
// at most POOWN_EXPIRATION_BLOCKS back; a block hash covers every block before it down to the genesis block.
#include <string>
#include <vector>

#include "zoobc/crypto/node_key.h"
#include "zoobc/crypto/node_key_text.h"
#include "zoobc/database/database.h"

namespace zoobc::transaction {

inline constexpr crypto::SignDomain kNodeOwnershipDomain{"ZBC-NODE-OWNER-V1"};

inline Result<std::vector<uint8_t>> MakeNodeOwnershipProof(const crypto::NodeSigningKey& key, const std::vector<uint8_t>& message) {
    auto signature = key.Sign(kNodeOwnershipDomain, message);
    if (signature.IsErr()) return Error{signature.GetError()};
    std::vector<uint8_t> proof = message;
    proof.insert(proof.end(), signature.Value().begin(), signature.Value().end());
    return proof;
}

inline constexpr uint32_t kProofLifeBlocks = 720;   // a proof over an older block is refused (POOWN_EXPIRATION_BLOCKS)

// How far below the tip the block of a proof made now lies: a short reorganisation, or a node a few blocks behind, still
// holds it. It leaves the owner 700 blocks to send it.
inline constexpr uint32_t kProofBlocksBelowTip = 20;

// The proof of `key` for the owner `account` over a recent block of the chain in `db`, as the one line the owner pastes
// (crypto::ReadNodeProofText). `height`: the block it names.
inline Result<std::string> NodeProofLine(database::Database& db, const crypto::NodeSigningKey& key, const std::vector<uint8_t>& account, uint32_t* height = nullptr) {
    auto row = db.QueryOne("SELECT height, block_hash FROM main_block WHERE is_main_chain = 1 AND height <= (SELECT CASE WHEN MAX(height) > " +
                           std::to_string(kProofBlocksBelowTip) + " THEN MAX(height) - " + std::to_string(kProofBlocksBelowTip) +
                           " ELSE MAX(height) END FROM main_block WHERE is_main_chain = 1) ORDER BY height DESC LIMIT 1");
    if (row.IsErr()) return Error{row.GetError().code, "the node's database gives no block to date the proof with: " + row.GetError().message};
    const uint32_t h = static_cast<uint32_t>(row.Value().GetInt64(0).ValueOr(0));
    const auto hash = row.Value().GetBlob(1).ValueOr(std::vector<uint8_t>());
    if (hash.size() != 32) return Error{ErrorCode::Internal, "local fault: block " + std::to_string(h) + " has no hash in the node's database"};
    std::vector<uint8_t> message = account;
    message.insert(message.end(), hash.begin(), hash.end());
    for (int i = 0; i < 4; ++i) message.push_back(static_cast<uint8_t>(h >> (8 * i)));
    auto proof = MakeNodeOwnershipProof(key, message);
    if (proof.IsErr()) return Error{proof.GetError()};
    if (height) *height = h;
    return crypto::WriteNodeProofText(key.PublicKey(), proof.Value());
}

}  // namespace zoobc::transaction
