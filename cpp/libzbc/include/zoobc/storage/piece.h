// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Phase 1 — content-addressed pieces. A blob is named by the hash of its bytes
// (piece_id = SHA3-256(bytes)); a file is an ordered list of piece ids (the manifest),
// committed to by a single root hash. Immutable + verifiable + dedup-friendly.
#include <cstdint>
#include <string>
#include <vector>
#include "zoobc/common/result.h"

namespace zoobc {
namespace storage {

using Bytes = std::vector<uint8_t>;
using PieceId = std::vector<uint8_t>;   // 32-byte SHA3-256 of the piece bytes

constexpr size_t DEFAULT_PIECE_SIZE = 1024 * 1024;  // 1 MiB

// Content address of a blob: piece_id = SHA3-256(bytes).
Result<PieceId> ComputePieceId(const Bytes& bytes);

std::string ToHex(const Bytes& b);
Result<Bytes> FromHex(const std::string& hex);

// The durable, shareable description of a file; `root` (below) commits to it in one hash.
struct FileManifest {
    uint64_t total_size = 0;
    uint32_t piece_size = DEFAULT_PIECE_SIZE;
    std::vector<PieceId> piece_ids;   // ordered
};

// root = SHA3-256( piece_size(4 LE) ‖ total_size(8 LE) ‖ piece_ids[0] ‖ piece_ids[1] … ) — deterministic.
Result<PieceId> ManifestRoot(const FileManifest& m);

struct SplitResult {
    FileManifest manifest;
    std::vector<Bytes> pieces;        // aligned 1:1 with manifest.piece_ids
};

// Split content into fixed-size pieces (last may be shorter). Deterministic; empty -> empty manifest.
Result<SplitResult> Split(const Bytes& content, size_t piece_size = DEFAULT_PIECE_SIZE);

// Reassemble a file from its pieces (manifest order), verifying each piece against its id
// and the final length against total_size. Any mismatch is an error (tamper/corruption safe).
Result<Bytes> Reassemble(const FileManifest& manifest, const std::vector<Bytes>& pieces);

}  // namespace storage
}  // namespace zoobc
