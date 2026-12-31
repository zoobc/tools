// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "zoobc/storage/piece.h"
#include "zoobc/crypto/hash.h"
#include <algorithm>

namespace zoobc {
namespace storage {

Result<PieceId> ComputePieceId(const Bytes& bytes) {
    return crypto::Hash::SHA3_256(bytes);
}

std::string ToHex(const Bytes& b) {
    static const char* H = "0123456789abcdef";
    std::string s;
    s.reserve(b.size() * 2);
    for (uint8_t c : b) { s.push_back(H[c >> 4]); s.push_back(H[c & 0xF]); }
    return s;
}

Result<Bytes> FromHex(const std::string& hex) {
    if (hex.size() % 2 != 0)
        return Result<Bytes>(Error(ErrorCode::InvalidArgument, "odd hex length"));
    auto nyb = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    Bytes out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nyb(hex[i]), lo = nyb(hex[i + 1]);
        if (hi < 0 || lo < 0)
            return Result<Bytes>(Error(ErrorCode::InvalidArgument, "bad hex char"));
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

static void put_u32le(Bytes& b, uint32_t v) { for (int i = 0; i < 4; i++) b.push_back(static_cast<uint8_t>(v >> (8 * i))); }
static void put_u64le(Bytes& b, uint64_t v) { for (int i = 0; i < 8; i++) b.push_back(static_cast<uint8_t>(v >> (8 * i))); }

Result<PieceId> ManifestRoot(const FileManifest& m) {
    Bytes buf;
    put_u32le(buf, m.piece_size);
    put_u64le(buf, m.total_size);
    for (const auto& id : m.piece_ids) buf.insert(buf.end(), id.begin(), id.end());
    return crypto::Hash::SHA3_256(buf);
}

Result<SplitResult> Split(const Bytes& content, size_t piece_size) {
    if (piece_size == 0)
        return Result<SplitResult>(Error(ErrorCode::InvalidArgument, "piece_size must be > 0"));
    SplitResult r;
    r.manifest.total_size = content.size();
    r.manifest.piece_size = static_cast<uint32_t>(piece_size);
    size_t off = 0;
    while (off < content.size()) {
        size_t n = std::min(piece_size, content.size() - off);
        Bytes piece(content.begin() + off, content.begin() + off + n);
        auto id = ComputePieceId(piece);
        if (id.IsErr()) return Result<SplitResult>(id.GetError());
        r.manifest.piece_ids.push_back(id.Value());
        r.pieces.push_back(std::move(piece));
        off += n;
    }
    return r;
}

Result<Bytes> Reassemble(const FileManifest& manifest, const std::vector<Bytes>& pieces) {
    if (pieces.size() != manifest.piece_ids.size())
        return Result<Bytes>(Error(ErrorCode::InvalidArgument, "piece count != manifest"));
    Bytes out;
    out.reserve(manifest.total_size);
    for (size_t i = 0; i < pieces.size(); i++) {
        auto id = ComputePieceId(pieces[i]);
        if (id.IsErr()) return Result<Bytes>(id.GetError());
        if (id.Value() != manifest.piece_ids[i])
            return Result<Bytes>(Error(ErrorCode::ValidationError, "piece " + std::to_string(i) + " hash mismatch"));
        out.insert(out.end(), pieces[i].begin(), pieces[i].end());
    }
    if (out.size() != manifest.total_size)
        return Result<Bytes>(Error(ErrorCode::ValidationError, "reassembled size != total_size"));
    return out;
}

}  // namespace storage
}  // namespace zoobc
