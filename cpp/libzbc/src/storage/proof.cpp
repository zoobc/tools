// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "zoobc/storage/proof.h"
#include "zoobc/crypto/hash.h"
#include <map>
#include <unordered_set>

namespace zoobc {
namespace storage {

static void put_u64le(Bytes& b, uint64_t v) { for (int i = 0; i < 8; i++) b.push_back(static_cast<uint8_t>(v >> (8 * i))); }

Bytes DeriveChallengeNonce(const Bytes& block_seed, const PieceId& piece_id, uint64_t round) {
    Bytes buf;
    buf.reserve(block_seed.size() + piece_id.size() + 8);
    buf.insert(buf.end(), block_seed.begin(), block_seed.end());
    buf.insert(buf.end(), piece_id.begin(), piece_id.end());
    put_u64le(buf, round);
    auto h = crypto::Hash::SHA3_256(buf);
    return h.IsOk() ? h.Value() : Bytes{};
}

Result<Bytes> ComputeProof(const Bytes& piece_bytes, const Bytes& nonce) {
    Bytes buf;
    buf.reserve(piece_bytes.size() + nonce.size());
    buf.insert(buf.end(), piece_bytes.begin(), piece_bytes.end());
    buf.insert(buf.end(), nonce.begin(), nonce.end());
    return crypto::Hash::SHA3_256(buf);
}

Result<Bytes> AuthoritativeProof(const PieceId& piece_id, const Bytes& piece_bytes, const Bytes& nonce) {
    auto id = ComputePieceId(piece_bytes);
    if (id.IsErr()) return Result<Bytes>(id.GetError());
    if (id.Value() != piece_id)
        return Result<Bytes>(Error(ErrorCode::ValidationError, "bytes do not match piece id"));
    return ComputeProof(piece_bytes, nonce);
}

ProofVerdict TallyProofs(const std::vector<Bytes>& expected_holders,
                         const std::vector<ProofSubmission>& submissions,
                         size_t quorum,
                         const Bytes& authoritative) {
    ProofVerdict v;

    // Collapse to one submission per node (last wins), skipping silent (empty) ones.
    std::map<std::string, Bytes> proofByNode;   // node_hex -> proof
    std::map<std::string, Bytes> idByNode;      // node_hex -> node_id bytes
    for (const auto& s : submissions) {
        if (s.proof.empty()) continue;
        std::string nh = ToHex(s.node_id);
        proofByNode[nh] = s.proof;
        idByNode[nh] = s.node_id;
    }

    // Truth = authoritative if given, else the value agreed by the most distinct nodes.
    Bytes truth = authoritative;
    if (truth.empty()) {
        std::map<std::string, int> tally;               // proof_hex -> count
        std::map<std::string, Bytes> proofByHex;
        for (const auto& kv : proofByNode) { std::string ph = ToHex(kv.second); tally[ph]++; proofByHex[ph] = kv.second; }
        int best = 0; std::string bestHex; int at_best = 0;
        for (const auto& kv : tally) { if (kv.second > best) { best = kv.second; bestHex = kv.first; at_best = 1; } else if (kv.second == best) ++at_best; }
        // A tie between proofs is not a majority: no truth, nothing confirmed (6 F1 / 19 F2).
        if (best > 0 && at_best == 1) truth = proofByHex[bestHex];
    }

    // Classify each submitting node against the truth.
    size_t agree = 0;
    std::unordered_set<std::string> submitted;
    for (const auto& kv : proofByNode) {
        submitted.insert(kv.first);
        if (!truth.empty() && kv.second == truth) { v.honest.push_back(idByNode[kv.first]); agree++; }
        else v.faulty.push_back(idByNode[kv.first]);
    }
    // Expected holders that stayed silent.
    for (const auto& h : expected_holders) if (!submitted.count(ToHex(h))) v.missing.push_back(h);

    v.agreed_proof = truth;
    v.confirmed = (!truth.empty() && agree >= quorum);
    return v;
}

}  // namespace storage
}  // namespace zoobc
