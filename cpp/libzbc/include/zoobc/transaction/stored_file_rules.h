// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// What a StoreFile body must say: the owner-bound root and the declared sizes. Pure functions of the body, no state; the
// rent such a file pays is transaction/rent_schedule.h, which includes this. Apart from it so that the command-line
// tools, which only build and check the body, do not carry the chain's state with them.
#include <cstdint>
#include <string>
#include <vector>

#include "zoobc/common/constants.h"
#include "zoobc/crypto/hash.h"

namespace zoobc {
namespace transaction {
namespace rent_schedule {

// Rule stored_file_owner_root: the root a StoreFile names is SHA3("ZBC-STORED-FILE" || the manifest root || the
// owner's canonical account || the access block exactly as the body carries it (empty when there is none)), so the
// record belongs to the account that signed it: another account's StoreFile of the same body names a root it cannot
// match, and its own StoreFile of the same pieces is its own record.
inline std::vector<uint8_t> OwnerBoundRoot(const std::vector<uint8_t>& manifest_root, const std::vector<uint8_t>& owner,
                                           const std::vector<uint8_t>& access_block) {
    const char* tag = "ZBC-STORED-FILE";
    std::vector<uint8_t> buf(tag, tag + 15);
    buf.insert(buf.end(), manifest_root.begin(), manifest_root.end());
    buf.push_back(static_cast<uint8_t>(owner.size()));
    buf.insert(buf.end(), owner.begin(), owner.end());
    buf.insert(buf.end(), access_block.begin(), access_block.end());
    auto h = crypto::Hash::SHA3_256(buf);
    return h.IsOk() ? h.Value() : std::vector<uint8_t>{};
}

// Rule stored_file_size_bound: the one piece size a StoreFile may declare (the upload route's, storage::DEFAULT_PIECE_SIZE).
constexpr uint32_t kStoredFilePieceSize = 1024 * 1024;

// Rule stored_file_size_bound: the declared sizes agree with the pieces. Every piece is at most piece_size bytes and
// every piece but the last is full, so the file is longer than n - 1 pieces and at most n pieces. A row anchored
// before the rule is judged by its own piece size (at most 1 MiB); a new StoreFile must also declare exactly 1 MiB.
inline bool StoredFileSizeSound(uint64_t total_size, uint32_t piece_size, size_t piece_count) {
    if (piece_size == 0 || piece_size > kStoredFilePieceSize) return false;
    if (piece_count == 0 || piece_count > constants::STORE_FILE_MAX_PIECES) return false;
    const uint64_t n = static_cast<uint64_t>(piece_count), ps = piece_size;   // n * ps < 2^37: no overflow
    return total_size > (n - 1) * ps && total_size <= n * ps;
}

// Rule stored_file_size_bound, for a new StoreFile: empty when the declared sizes are accepted, else the reason.
// Repeated piece ids stay allowed: a file whose content repeats (a run of zero MiB) splits into equal pieces, and the
// rent counts every piece, so a repeat only makes its sender pay for a piece the holders keep once.
inline std::string StoreFileSizeProblem(uint64_t total_size, uint32_t piece_size, uint32_t piece_count) {
    if (piece_size != kStoredFilePieceSize)
        return "piece_size must be " + std::to_string(kStoredFilePieceSize) + " bytes (1 MiB), not " + std::to_string(piece_size);
    if (!StoredFileSizeSound(total_size, piece_size, piece_count))
        return "total_size " + std::to_string(total_size) + " does not fit " + std::to_string(piece_count) +
               " piece(s) of 1 MiB (it must be above " + std::to_string(static_cast<uint64_t>(piece_count ? piece_count - 1 : 0) * kStoredFilePieceSize) +
               " and at most " + std::to_string(static_cast<uint64_t>(piece_count) * kStoredFilePieceSize) + ")";
    return "";
}

}  // namespace rent_schedule
}  // namespace transaction
}  // namespace zoobc
