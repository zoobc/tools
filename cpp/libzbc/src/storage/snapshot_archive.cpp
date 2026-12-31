// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/storage/snapshot_archive.cpp: only what the tools call, unchanged.
#include "zoobc/storage/snapshot_archive.h"

#include <map>
#include <set>

#include "zoobc/common/constants.h"
#include "zoobc/crypto/hash.h"

namespace zoobc {

namespace storage {

namespace {

Bytes TaggedHash(const char* tag, const Bytes& a, const Bytes& b = {}) {
    const std::string t = tag;
    Bytes buf(t.begin(), t.end());
    buf.insert(buf.end(), a.begin(), a.end());
    buf.insert(buf.end(), b.begin(), b.end());
    auto h = crypto::Hash::SHA3_256(buf);
    return h.IsOk() ? h.Value() : Bytes{};
}

Bytes U32LE(uint32_t v) {
    Bytes n(4);
    for (int i = 0; i < 4; ++i) n[static_cast<size_t>(i)] = static_cast<uint8_t>(v >> (8 * i));
    return n;
}

Bytes LeafOf(const Bytes& piece_hash, uint32_t origin) { return TaggedHash("ZBC-PL-LEAF", piece_hash, U32LE(origin)); }

Bytes NodeOf(const Bytes& left, const Bytes& right) { return TaggedHash("ZBC-PL-NODE", left, right); }

Bytes RootOf(uint32_t count, const Bytes& top) { return TaggedHash("ZBC-PL-ROOT", U32LE(count), top); }

// The leaves of a list, or empty when it is no list of 1 to kArchiveMaxChunks 32-byte hashes with one origin each.
std::vector<Bytes> Leaves(const std::vector<Bytes>& piece_hashes, const std::vector<uint32_t>& origins) {
    std::vector<Bytes> level;
    if (piece_hashes.empty() || piece_hashes.size() > kArchiveMaxChunks || origins.size() != piece_hashes.size()) return level;
    level.reserve(piece_hashes.size());
    for (size_t i = 0; i < piece_hashes.size(); ++i) {
        if (piece_hashes[i].size() != 32) return {};
        level.push_back(LeafOf(piece_hashes[i], origins[i]));
    }
    return level;
}

// One level up: pairs hashed, an odd last node carried up unchanged.
std::vector<Bytes> Up(const std::vector<Bytes>& level) {
    std::vector<Bytes> up;
    up.reserve((level.size() + 1) / 2);
    for (size_t i = 0; i + 1 < level.size(); i += 2) up.push_back(NodeOf(level[i], level[i + 1]));
    if (level.size() % 2) up.push_back(level.back());
    return up;
}

}  // namespace

PieceTree BuildPieceTree(const std::vector<Bytes>& piece_hashes, const std::vector<uint32_t>& origins) {
    PieceTree t;
    std::vector<Bytes> level = Leaves(piece_hashes, origins);
    if (level.empty()) return t;
    t.levels.push_back(level);
    while (t.levels.back().size() > 1) t.levels.push_back(Up(t.levels.back()));
    return t;
}

std::vector<Bytes> PiecePath(const PieceTree& tree, uint32_t index) {
    std::vector<Bytes> path;
    if (tree.levels.empty() || index >= tree.levels[0].size()) return path;
    size_t at = index;
    for (size_t l = 0; l + 1 < tree.levels.size(); ++l) {
        const size_t sibling = at ^ 1;
        if (sibling < tree.levels[l].size()) path.push_back(tree.levels[l][sibling]);   // none for an odd last node
        at /= 2;
    }
    return path;
}

std::vector<Bytes> PiecePath(const std::vector<Bytes>& piece_hashes, const std::vector<uint32_t>& origins, uint32_t index) {
    if (index >= piece_hashes.size()) return {};
    return PiecePath(BuildPieceTree(piece_hashes, origins), index);
}

bool VerifyPiecePath(const Bytes& root, uint32_t count, uint32_t index, const Bytes& piece_hash, uint32_t origin,
                     const std::vector<Bytes>& path) {
    if (root.size() != 32 || count == 0 || count > kArchiveMaxChunks || index >= count || piece_hash.size() != 32) return false;
    if (path.size() > kPiecePathMaxDepth) return false;
    Bytes h = LeafOf(piece_hash, origin);
    size_t at = index, width = count, used = 0;
    while (width > 1) {
        if ((at ^ 1) < width) {   // a sibling at this level; the odd last node has none and goes up unchanged
            if (used >= path.size() || path[used].size() != 32) return false;
            h = (at & 1) ? NodeOf(path[used], h) : NodeOf(h, path[used]);
            ++used;
        }
        at /= 2;
        width = (width + 1) / 2;
    }
    return used == path.size() && RootOf(count, h) == root;
}

}  // namespace storage

}  // namespace zoobc
