// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Snapshot format 4 (rule snapshot_pieces): the snapshot cut into pieces by stable keys, so that two snapshots share
// every piece whose rows did not change (owner's design, docs/DECENTRALIZED_STORAGE.md §6).
//
// The CONTENT is format 3's (snapshot_state_tables.h, GoSnapshotService): the same state tables, the same sections, the
// same rows in the same order, each row the same bytes. Only the cut differs. Format 3 is one CBOR document cut every
// 102,400 bytes, so one changed row moves every later byte and two snapshots share no chunk. Format 4 cuts each part (a
// state table, or a section: Blocks, RecentTransactions, ...) at its rows' keys:
//
//   part      every state table in StateTableSpecs order, then every section in the document's order; a part's rows in
//             format 3's order, but for a table that names a piece_order column (storage_proof: its epoch), whose rows
//             go by that column first (the same rows; no reader of such a table takes them in storage order)
//   key       a state table's key columns (the account address, a token id, a node id, ...; its height when it has no
//             key; its piece_order column when it names one); the height of a block; the block height of a transaction
//             or a receipt (a block's transactions stay together)
//   cut       once a piece holds at least kMinBodyBytes (4 KiB) of rows, it ends after the last row of key k when
//             SHA3-256("ZBC-PIECE-CUT" || len(part) || part || k), read as a 32-bit number (little end first), is below
//             2^32 x (bytes of k's rows) / the part's target; below that size no key ends it. Pieces of about 8 KiB in a
//             state table cut by its key (kStateTargetBytes, 4 KiB, beyond the minimum), where rows change one by one and
//             small pieces keep the dormant ones together, and of about 32 KiB in a part cut by height or epoch
//             (kHistoryTargetBytes, 28 KiB, beyond the minimum: the sections, a piece_order table), which two snapshots
//             share in whole runs; a function of the rows only (their keys and their bytes). A piece also ends before its
//             rows would pass kMaxBodyBytes; a single row longer than that is spread over pieces of exactly kMaxBodyBytes.
//             So a piece but a part's last holds between 4 KiB and kMaxBodyBytes of rows, except one that a row too long
//             to join it follows (a row of more than kMaxBodyBytes - 4 KiB, about 98 KB: an escrow's instruction of up to
//             128,000 bytes, in its escrow row and its transaction's), which ends at whatever size it has; and a part of B
//             bytes makes at most B / 4 KiB + 1 + L pieces whatever keys its rows have, L its rows of more than about
//             98 KB. Whoever chooses keys (an account's address) cannot make more pieces than the bytes he pays for
//             (second reading, H1: without the minimum, ground addresses made one 79-byte piece per account), and a long
//             row buys at most one small piece for about 98 KB of bytes its sender pays a fee for (second look, N1).
//   piece     CBOR [part name, bytes]: the bytes are a slice of the part's rows, each row the CBOR item format 3 writes
//   trailer   the last piece: CBOR ["Trailer", bytes of {"SnapshotFormat": 4, "Parts": [[kind, name, columns or null,
//             rows, pieces], ...]}], kind 0 = state table, 1 = section, in the order the parts' pieces come
//
// The manifest is the list of the pieces' SHA3-256 hashes in that order; the snapshot's hash is the SHA3-256 of the
// pieces' bytes one after the other (as in format 3, the hash of the snapshot's bytes). No piece is longer than
// SNAPSHOT_CHUNK_SIZE_BYTES, the size every node serves and every archive holder takes.
//
// A reader puts the pieces back together as the format-3 payload of the same state (TranscodeToPayload: byte for byte,
// but for the order of a piece_order table's rows) and applies that with the format-3 code.
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

#include "zoobc/common/constants.h"
#include "zoobc/common/result.h"
#include "zoobc/services/snapshot_state_tables.h"

namespace zoobc {
namespace services {
namespace pieces {

constexpr uint32_t kFormat = 4;
// The smallest body a key's hash may end: one 4 KiB disk block, which a smaller piece costs anyway.
constexpr size_t kMinBodyBytes = 4096;
constexpr uint64_t kStateTargetBytes = 4096;     // beyond the minimum: pieces of about 8 KiB
constexpr uint64_t kHistoryTargetBytes = 28672;  // beyond the minimum: pieces of about 32 KiB
constexpr size_t kMaxPieceBytes = constants::SNAPSHOT_CHUNK_SIZE_BYTES;
constexpr size_t kMaxBodyBytes = kMaxPieceBytes - 256;   // the wrapper: an array head, the part's name, a bytes head
constexpr size_t kMaxPartNameBytes = 128;
constexpr const char* kTrailer = "Trailer";
// The field a section's row is cut by: a block's height, a transaction's or a receipt's block height (a block's transactions
// stay together). Sections take kHistoryTargetBytes.
inline const char* SectionCutField(const std::string& section) {
    return (section == "Blocks" || section == "FundedBlocks") ? "Height" : "BlockHeight";
}

// Does a piece of `part` (pieces of about `target` bytes) end after the rows of `key`, which take `key_bytes` bytes?
bool CutAfter(const std::string& part, const std::vector<uint8_t>& key, uint64_t key_bytes, uint64_t target);

// The bytes of one piece: CBOR [part, body].
std::vector<uint8_t> EncodePiece(const std::string& part, const uint8_t* body, size_t size);

using PieceSink = std::function<Result<void>(const std::vector<uint8_t>& piece)>;

// One part's rows, in order, cut into pieces given to `sink`.
class PartCutter {
public:
    PartCutter(std::string part, PieceSink sink, uint64_t target);
    // `key`: the row's key (its CBOR values one after the other); `row`: the row's CBOR item.
    Result<void> Row(const std::vector<uint8_t>& key, const std::vector<uint8_t>& row);
    Result<void> Finish();
    uint64_t Rows() const { return rows_; }
    uint64_t Pieces() const { return pieces_; }

private:
    Result<void> Emit(size_t n);
    std::string part_;
    PieceSink sink_;
    uint64_t target_;
    std::vector<uint8_t> body_;
    std::vector<uint8_t> key_;
    bool has_key_ = false, finished_ = false;
    uint64_t key_bytes_ = 0, rows_ = 0, pieces_ = 0;
};

struct Part {
    bool table = false;                 // a state table (format 3's StateTables) or a section of the payload
    std::string name;
    std::vector<std::string> columns;   // a state table's columns, in the order its rows carry them
    uint64_t rows = 0, pieces = 0;
};
std::vector<uint8_t> EncodeTrailer(const std::vector<Part>& parts);

// Format 4's first byte is an array head of two; format 3 starts with a map head.
bool IsPieces(const uint8_t* data, size_t size);

// The pieces of a snapshot one after the other (as downloaded or read from its folder) put back together as the format-3
// payload they carry, written to `out` piece by piece: byte for byte what the format-3 builder writes for the same state.
// Malformed input is a refusal (ValidationError), never an exception: a piece that is not [text, bytes], no trailer at
// the end, pieces that do not follow the trailer's parts, a part whose bytes are not exactly its number of CBOR items.
Result<void> TranscodeToPayload(const uint8_t* data, size_t size, const CborSink& out);

// On a node's disk: every piece once in `pool` (named by its hash, as a chunk is), and a hard link to it in the
// snapshot's folder; a snapshot folder deleted drops its links, and Sweep deletes the pool files no folder links to.
class PieceFolder {
public:
    PieceFolder(std::string dir, std::string pool) : dir_(std::move(dir)), pool_(std::move(pool)) {}
    Result<void> Put(const std::vector<uint8_t>& hash, const std::vector<uint8_t>& bytes);
    size_t Written() const { return written_; }   // pieces this folder wrote to the pool (the rest were there already)
    size_t Linked() const { return linked_; }
private:
    std::string dir_, pool_;
    size_t written_ = 0, linked_ = 0;
};
// Deletes every file of `pool` that no snapshot folder links to (one link left: the pool's own). Returns how many.
Result<size_t> SweepPool(const std::string& pool);
// The name of a pool directory inside a snapshots directory: never a snapshot's name (base64 of 32 bytes is 44 characters).
inline std::string PoolOf(const std::string& snapshots_dir) { return snapshots_dir + "/.pieces"; }
// A piece of this node's pool by its hash (NotFound when it holds none). Not verified here: the caller checks the hash.
Result<std::vector<uint8_t>> ReadPooled(const std::string& snapshots_dir, const std::vector<uint8_t>& hash);

}  // namespace pieces
}  // namespace services
}  // namespace zoobc
