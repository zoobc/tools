// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// The StateTables section of the snapshot payload (format 3, constants::SNAPSHOT_FORMAT_VERSION):
// every consensus state table, every column.
//
// Each table in StateTableSpecs() travels with every column active under the chain's rules, read from
// the schema rather than a hand-written list. A later rule-gated column is omitted while its rule is
// off, so old-chain payload bytes keep their old schema. What travels:
//   - a versioned table (it has `latest`): the newest row per key at or below the snapshot height
//     (node_registry: also every row since the safe height, the window blocksmith selection reads;
//     oracle_attestation: also every row a node's count of its own attestations reads, rule node_attests_any_event);
//     a versioned table with no key (fee_scale, node_admission_timestamp): every row at or below it;
//   - an unversioned table with a height column: every row at or below the height;
//   - a table with no height column (consensus_parameters, bridge_coin): the whole table.
// `latest` itself never travels: it depends on how far past the snapshot the exporting node is, so
// carrying it would make two honest nodes write different bytes for the same snapshot. The importer
// recomputes it (the newest row per key is latest), exactly as a rollback does. Spendable balances
// travel equal to the balance (a mempool reservation is local). Rows are ordered by key and height,
// and values keep their SQLite type, so every node writes the same bytes.
//
// The windowed histories (main_block, zbc_transaction, published_receipt) keep their own sections.
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <string>
#include <vector>

#include "nlohmann/json.hpp"
#include "zoobc/common/result.h"
#include "zoobc/database/database.h"

namespace zoobc {
namespace services {

struct StateTableSpec {
    const char* table;
    const char* height_col;          // nullptr: no height, the whole table travels
    bool versioned;                  // has a `latest` flag
    std::vector<const char*> key;    // what a versioned row is newest for; empty = every row travels
    bool recent_history = false;     // also every row between the safe height and the snapshot height
    // The rule that owns the table: it travels only while that rule is active at the snapshot height, so a
    // snapshot of a chain below the rule keeps its old bytes. nullptr = ungated, always travels. One list for the
    // builder and the roundtrip test (review 2026-11-05, R3-12).
    const char* gate = nullptr;
    // Format 4 (snapshot_pieces.h): a table whose rows are only ever added and forgotten by this column (an epoch) may travel
    // ordered by it first, then by its key, and be cut at its values, so that two snapshots share every piece of the
    // epochs both carry; in key order every new epoch touches every piece. Only for a table no reader takes in storage
    // order (each read has its own ORDER BY or asks whether a row exists), since a joiner stores the rows as they travel.
    const char* piece_order = nullptr;
    // A column the rows travel by after the key and the height, for a table whose key does not tell its rows of one
    // height apart (outside the key: a term inside it would change the order, and the bytes, of every snapshot).
    const char* order_tail = nullptr;
    // The rule from whose height the table leaves the snapshot (the design's "until_rule"; rule
    // bridge_committee_tables_forgotten): a snapshot of a height where it is active does not name the table at all, one
    // below it names the table as before (empty or not). The import reads no rule: a table a snapshot does not carry is
    // left as the joiner holds it (StateTableLeftOutAt says when).
    const char* until_rule = nullptr;
};
// The gate of a table by name (nullptr when ungated or unknown).
const char* StateTableGate(const std::string& table);
// Whether a snapshot of `snapshot_height` leaves `spec`'s table out by its until_rule (bridge_key: only where rule
// bridge_declaring_nodes, which ends its writes and reads, is active too).
bool StateTableLeftOutAt(const StateTableSpec& spec, uint32_t snapshot_height);
const std::vector<StateTableSpec>& StateTableSpecs();

Result<void> AppendStateTables(database::Database& db, uint32_t snapshot_height, uint32_t safe_from_height,
                               nlohmann::ordered_json& payload);

// SPINE-05 / STATE-04: a snapshot built as a stream, never whole in memory. Bytes go to a sink as they are produced (a
// chunk writer, a hash, a vector); an error from the sink stops the writer and is returned.
using CborSink = std::function<Result<void>(const uint8_t* data, size_t size)>;
// The StateTables section's value, byte for byte what to_cbor of AppendStateTables' document gives, read row by row
// from the database and written row by row: one row in memory at a time, never the table.
Result<void> WriteStateTablesCbor(database::Database& db, uint32_t snapshot_height, uint32_t safe_from_height,
                                  const CborSink& sink);
// The whole payload, byte for byte to_cbor of the document `sections` with StateTables inserted after its first key:
// `sections` is the payload's document without StateTables and starts with SnapshotFormat (the order the builder has
// always written). The windowed sections stay documents (bounded by their windows); the state tables are streamed.
Result<void> WriteSnapshotPayloadCbor(database::Database& db, uint32_t snapshot_height, uint32_t safe_from_height,
                                      const nlohmann::ordered_json& sections, const CborSink& sink);
// The same, with the value of each section named in `streamed` written by its writer in place of its value in `sections`
// (which keeps the key, so the payload's map and its order stay those of the document): a window of rows read and
// written one row at a time, byte for byte what to_cbor of the section's value would give.
using CborSectionWriter = std::function<Result<void>(const CborSink& sink)>;
Result<void> WriteSnapshotPayloadCbor(database::Database& db, uint32_t snapshot_height, uint32_t safe_from_height,
                                      const nlohmann::ordered_json& sections, const CborSink& sink,
                                      const std::map<std::string, CborSectionWriter>& streamed);
// Format 4 (rule snapshot_pieces, snapshot_pieces.h): the same tables, columns and rows as WriteStateTablesCbor, each table
// a part cut into pieces at its rows' stable keys and given to `sink`; `parts` gets each table's columns, rows and pieces.
namespace pieces { struct Part; using PieceSink = std::function<Result<void>(const std::vector<uint8_t>& piece)>; }
Result<void> WriteStateTablePieces(database::Database& db, uint32_t snapshot_height, uint32_t safe_from_height,
                                   const pieces::PieceSink& sink, std::vector<pieces::Part>& parts);
// How format 4 makes each state table a part, one line a table in part order: the columns its rows are cut by, the target
// its pieces take beyond the minimum, the order its rows travel in. What the known-answer test pins (second look, N2): a
// change here alters format-4 bytes and leaves format 3 as it was.
Result<std::vector<std::string>> DescribeStatePieces(database::Database& db, uint32_t snapshot_height, uint32_t safe_from_height);
// A CBOR head (major type, length) in the shortest form, as nlohmann's encoder writes an array's, a map's or a string's.
void CborHead(std::vector<uint8_t>& out, uint8_t major, uint64_t n);

// Writes a payload as it is produced into chunk files of `chunk_size` bytes in `dir` (created), each file named by
// `name_of` its SHA3-256, and hashes the whole payload as it passes (incremental SHA3-256): the same chunk files, chunk
// hashes and full hash as cutting the finished payload, with one chunk in memory at a time. Finish writes the last,
// shorter chunk; the caller moves `dir` to the name the full hash gives.
class SnapshotChunkWriter {
public:
    SnapshotChunkWriter(std::string dir, size_t chunk_size, std::function<std::string(const std::vector<uint8_t>&)> name_of);
    ~SnapshotChunkWriter();
    SnapshotChunkWriter(const SnapshotChunkWriter&) = delete;
    SnapshotChunkWriter& operator=(const SnapshotChunkWriter&) = delete;
    Result<void> Write(const uint8_t* data, size_t size);
    CborSink Sink() { return [this](const uint8_t* d, size_t n) { return Write(d, n); }; }
    Result<void> Finish();
    const std::vector<uint8_t>& FullHash() const { return full_hash_; }
    const std::vector<std::vector<uint8_t>>& ChunkHashes() const { return chunk_hashes_; }
    uint64_t Size() const { return size_; }
private:
    Result<void> Flush();
    struct Hasher;
    std::string dir_;
    size_t chunk_size_;
    std::function<std::string(const std::vector<uint8_t>&)> name_of_;
    std::unique_ptr<Hasher> hasher_;
    std::vector<uint8_t> buffer_;
    std::vector<uint8_t> full_hash_;
    std::vector<std::vector<uint8_t>> chunk_hashes_;
    uint64_t size_ = 0;
    bool finished_ = false;
};

}  // namespace services

namespace sync {
Result<void> ApplyStateTables(database::Database& db, const nlohmann::json& payload, uint32_t reference_height);
// The same apply read straight from the payload's CBOR (SPINE-05 / STATE-04): each row is inserted as it is parsed, so
// the state tables are never one document in memory. Same checks, same refusals, same rows and latest flags as
// ApplyStateTables of the decoded payload; a malformed payload is a refusal, never an exception.
Result<void> ApplyStateTablesCbor(database::Database& db, const uint8_t* data, size_t size, uint32_t reference_height);
// The payload's document without its StateTables section (the windowed sections the fast sync applies from documents),
// decoded without ever holding the state tables.
Result<nlohmann::json> DecodeSnapshotPayloadWithoutStateTables(const uint8_t* data, size_t size);
}  // namespace sync
}  // namespace zoobc
