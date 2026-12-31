// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// The archive (SP12, a13/b14, call 10; 0.5.8): the DECENTRALISED
// STORAGE keeps every snapshot from block 0, each snapshot's pieces held by a few registered nodes
// chosen by lot (storage_replication, 5), not every node. Every node keeps only its last snapshots
// locally, as before. Anyone can then travel the spine to any past snapshot and rebuild it piece by
// piece from its holders.
//
// What every node must compute alike, from main-chain state only (the spine's manifest table is
// another chain's state: a node's spine lags or leads its main chain, so no balance may depend on it):
//
//   membership  A snapshot is in the archive once two thirds of the registry have attested its
//               identity: the oracle event "ZBCSNAP1:<reference height>" with the value
//               "<full_file_hash, 64 hex>:<chunk count>", sent by each node after it built that
//               snapshot (a fee-free AttestEvent duty) and resolved by the oracle step like any fact.
//               The resolved rows (oracle_result: consensus state, never pruned, rolled back by height,
//               carried in snapshots) ARE the archive; a snapshot two thirds never agreed on is not in it.
//   naming      Chunk i of an archived snapshot is named ArchiveChunkKey(full_file_hash, i): the network
//               agrees on each snapshot's hash and chunk count, not on every chunk's hash, so a chunk is
//               named by its place. The holders map the name to the chunk's bytes through the manifest
//               the spine carries (its chunk hashes); a proof answers for the bytes at that place.
//   holders     SelectReplicas(name, seed = full_file_hash, registered node keys, K = storage_replication).
//               The seed is fixed per snapshot, so a chunk moves only when one of its holders leaves the
//               registry (to the next node in its order); the epoch seed of stored files would reshuffle
//               the whole archive every epoch.
//   sample      Each storage epoch, PickSample(epoch seed, archive size, 64) positions over the archive in
//               (reference height, chunk index) order, as of the epoch's first block; only the holders of
//               the sampled chunks prove that epoch.
//
// Rule archive_pieces_by_hash (bundle 604, D169, D74): a snapshot of a height at or above the rule's is ROOTED: its
// attestation's value is "<full_file_hash hex>:<pieces>:<root hex>", root = PieceListRoot of its manifest's piece hashes
// in order, each with its ORIGIN, and each of its pieces is held by SelectReplicas(the piece's own hash, the salt of its
// origin, registered node keys, K): the same nodes for every snapshot that holds the piece while it stays.
//   origin  the reference height of the snapshot the piece entered: origin(p, S) = origin(p, P) when p is in the piece
//           list of P, else S; P = PredecessorOf(S), the rooted snapshot of greatest height below S among those admitted
//           at or below block S (the archive as of the snapshot's own block, main-chain state: every node finds the
//           same P whenever it looks). A piece that leaves and comes back gets a new origin.
//   salt    ArchiveSalt(S, seed of block S + 1, seed of block S + 2), recorded in state at block S + 2 for every
//           snapshot height S (archive_place.h): nobody knows it when the rows of S are written, and once it is known
//           the piece's bytes are fixed, so the bytes cannot be ground until chosen nodes hold the piece (second reading
//           of 55c48c7b, H1: with a fixed seed an account could fill a piece with its own rows and grind them offline).
//           A producer can only withhold its block to pass the seed to the next one; two blocks' seeds make that two. The main chain knows a rooted snapshot's
// root, not its pieces' hashes, so a sampled place (snapshot, index) of a rooted snapshot is answered for only once a
// fee-free attestation "ZBCPLACE1:<epoch>:<first height>:<first index>" has named the piece in that epoch: its value
// lists one or more places, of one or several snapshots, each "<height>:<index>:<piece hash hex>:<path hex>" (the
// piece's Merkle path to that snapshot's root, VerifyPiecePath), so that one transaction names several (a block holds
// one transaction per account: rule TX1). Answers for a sampled place are taken before its piece is named, from any
// registry node; the tally counts only the named piece's holders. The place stays the name a proof is given under. A
// snapshot below the rule keeps the two-field value and its places' holders (archive_place.h).
#include <algorithm>
#include <cstdint>
#include <functional>
#include <string>
#include <utility>
#include <vector>
#include "zoobc/common/result.h"
#include "zoobc/storage/piece.h"
#include "zoobc/storage/proof.h"

namespace zoobc {
namespace storage {

constexpr const char* kArchiveEventPrefix = "ZBCSNAP1:";
constexpr const char* kPlaceEventPrefix = "ZBCPLACE1:";   // rule archive_pieces_by_hash: a sampled place's piece
constexpr size_t kArchiveSampleSize = 64;                 // chunks proven per storage epoch (the refresh, Q4)
// A sane bound on an attested chunk count: 400 GiB of format-3 chunks (100 KiB each); a format-4 piece holds at least 4 KiB
// of rows (snapshot_pieces.h kMinBodyBytes), so at least 16 GiB of snapshot at the most pieces.
constexpr uint32_t kArchiveMaxChunks = 1u << 22;
// A piece list's Merkle path has at most one hash a level of the tree: 22 for kArchiveMaxChunks (2^22) leaves.
constexpr size_t kPiecePathMaxDepth = 22;
// The forms' largest sizes (transaction/duty_body.h bounds the fee-free attestations by them):
constexpr size_t kArchiveEventIdMaxBytes = 9 + 10;                     // "ZBCSNAP1:" and a u32 height
constexpr size_t kArchiveEventValueMaxBytes = 64 + 1 + 10;             // the file hash in hex, ':', a u32 piece count
constexpr size_t kRootedEventValueMaxBytes = 64 + 1 + 10 + 1 + 64;     // ... ':' and the piece list's root in hex: 140
constexpr size_t kPlaceEventIdMaxBytes = 10 + 10 + 1 + 10 + 1 + 7;     // "ZBCPLACE1:", u32 epoch, ':', u32 height, ':', index < 2^22: 39
constexpr size_t kPlaceEntryMaxBytes = 10 + 1 + 7 + 1 + 10 + 1 + 64 + 1 + kPiecePathMaxDepth * 64;   // height, index, origin, piece, path: 1,503
// The entries joined by ';': an attestation's largest value (the bridge's). It is the bound that binds: an entry is at
// least 71 bytes (one-digit height, index and origin, no path), so at most 56 entries fit, and with the paths of real snapshots
// far fewer (about 5 of a 1,000-piece snapshot's, 10 hashes each); kArchiveSampleSize (64) never binds.
constexpr size_t kPlaceEventValueMaxBytes = 4096;
// Rule archive_pieces_by_hash: the resolutions one registry node may have written in one epoch (an honest node sends one
// to three: its places packed; a node that is no holder names only what the holders left).
constexpr size_t kMaxResolutionsPerNodeEpoch = 16;
constexpr int64_t kArchiveRewardShareMaxPpm = 500000;     // snapshot_reward_share_ppm is bounded 0..500,000
constexpr int64_t kArchiveRewardShareDefaultPpm = 100000; // 10 % of the longevity pool per storage epoch

// One snapshot of the archive: its reference height, identity and size, and the block that admitted it.
struct ArchivedSnapshot {
    uint32_t reference_height = 0;
    Bytes full_file_hash;          // 32 bytes
    uint32_t chunk_count = 0;
    uint32_t admitted_height = 0;  // the block whose oracle step resolved its attestation
    Bytes piece_root;              // rule archive_pieces_by_hash: PieceListRoot of its pieces (32 bytes); empty = placed by place
};

// One chunk of the archive, by place: the snapshot it belongs to and its index there.
struct ArchiveChunk {
    uint32_t reference_height = 0;
    Bytes full_file_hash;
    uint32_t index = 0;
    Bytes key;                     // ArchiveChunkKey(full_file_hash, index): its name in proofs (and its placement when not rooted)
    bool rooted = false;           // its snapshot is rooted: its holders follow the piece's own hash
    Bytes piece_hash;              // a rooted place's piece, once known (a resolution on chain; the manifest on a node)
    uint32_t origin = 0;           // ... the snapshot it entered
    Bytes salt;                    // ... and that snapshot's salt (archive_place.h): with the piece, its holders
};

std::string ArchiveEventId(uint32_t reference_height);
// The two-field value, or with `piece_root` (32 bytes) the rooted three-field value.
std::string ArchiveEventValue(const Bytes& full_file_hash, uint32_t chunk_count, const Bytes& piece_root = {});
// Strict: the event id and value must be exactly what ArchiveEventId / ArchiveEventValue write (either form; which form
// a height takes is the rule's, judged where the archive is read: snapshot_archive_state.h).
bool ParseArchiveEvent(const std::string& event_id, const std::string& value, ArchivedSnapshot& out);

// Rule archive_pieces_by_hash: the root of a snapshot's piece list. A binary SHA3-256 tree over the pieces in manifest
// order: leaf = SHA3("ZBC-PL-LEAF" || piece hash || origin u32 LE), node = SHA3("ZBC-PL-NODE" || left || right), a level's odd last node
// carried up unchanged (never paired with itself, so [a, b, c] and [a, b, c, c] differ); the root binds the number of
// pieces: SHA3("ZBC-PL-ROOT" || count u32 LE || top). Distinct tags keep a node from ever reading as a leaf, and the
// count fixes the tree's shape, so two lists share a root only through a SHA3 collision. Empty for an empty list, a list
// of more than kArchiveMaxChunks, a hash that is not 32 bytes, or origins that are not one a piece.
Bytes PieceListRoot(const std::vector<Bytes>& piece_hashes, const std::vector<uint32_t>& origins);
// The siblings from the leaf of piece `index` up to the top, one per level where it has one (none where it is the odd
// last node). Empty when `index` is out of range.
std::vector<Bytes> PiecePath(const std::vector<Bytes>& piece_hashes, const std::vector<uint32_t>& origins, uint32_t index);
// The tree of a list, built once, from which every path is read without hashing again (a 100,000-piece list took 101 ms
// a path built anew: second reading, L1). levels[0] are the leaves; empty for a list that has no root.
struct PieceTree {
    std::vector<std::vector<Bytes>> levels;
};
PieceTree BuildPieceTree(const std::vector<Bytes>& piece_hashes, const std::vector<uint32_t>& origins);
std::vector<Bytes> PiecePath(const PieceTree& tree, uint32_t index);
// Does `path` lead from `piece_hash` with `origin` at `index` of a list of `count` pieces to `root`? The shape comes from
// `count` (the attested piece count): a path one hash short or long, or for another count or origin, fails.
bool VerifyPiecePath(const Bytes& root, uint32_t count, uint32_t index, const Bytes& piece_hash, uint32_t origin,
                     const std::vector<Bytes>& path);

// The predecessor of the snapshot of `reference_height` (see "origin" above) in `canonical`, or nullptr.
const ArchivedSnapshot* PredecessorOf(const std::vector<ArchivedSnapshot>& canonical, uint32_t reference_height);
// The origins of `list`, the snapshot of `reference_height`'s pieces, given its predecessor's list and origins (both
// empty when it has none).
std::vector<uint32_t> OriginsOf(uint32_t reference_height, const std::vector<Bytes>& list, const std::vector<Bytes>& pred_list,
                                const std::vector<uint32_t>& pred_origins);
// The salt of the snapshot of `snapshot_height`: SHA3("ZBC-ARCHIVE-SALT" || height u32 LE || seed of block height + 1
// || seed of block height + 2).
Bytes ArchiveSalt(uint32_t snapshot_height, const Bytes& seed_after, const Bytes& seed_second_after);

// The pieces of sampled places, as a resolution names them: the id "ZBCPLACE1:<epoch>:<first height>:<first index>"
// (decimals, one spelling) with the value "<height>:<index>:<origin>:<piece hash>:<path>" for each place, joined by ';' (lower-case
// hex, a path 64 hex a hash), the places strictly rising by (height, index) from the id's, at most
// kPlaceEventValueMaxBytes (which binds before kArchiveSampleSize places). Each place: "<height>:<index>:<origin>:<piece
// hash>:<path>", the origin no later than the height (the leaf binds it).
struct NamedPlace {
    uint32_t reference_height = 0, index = 0, origin = 0;
    Bytes piece_hash;
    std::vector<Bytes> path;
};
struct PlaceResolution {
    uint32_t epoch = 0;
    std::vector<NamedPlace> places;
};
inline bool IsPlaceEvent(const std::string& event_id) { return event_id.rfind(kPlaceEventPrefix, 0) == 0; }
// A place's piece is a protocol event from rule archive_pieces_by_hash (`active(rule)`, the block's rule states): the id
// and the rule only. What transaction/fee_free_attestation.h builds on.
inline bool PlaceRoutedWith(const std::string& event_id, const std::function<bool(const char* rule)>& active) {
    return IsPlaceEvent(event_id) && active("archive_pieces_by_hash");
}
std::string PlaceEventId(uint32_t epoch, uint32_t first_height, uint32_t first_index);
std::string PlaceEventValue(const std::vector<NamedPlace>& places);
// Strict: exactly what PlaceEventId / PlaceEventValue write, within kPlaceEventIdMaxBytes / kPlaceEventValueMaxBytes.
bool ParsePlaceEvent(const std::string& event_id, const std::string& value, PlaceResolution& out);
// The fewest resolutions that name `places` (of any snapshots), in (height, index) order, each within the bounds above.
std::vector<std::pair<std::string, std::string>> PackPlaceEvents(uint32_t epoch, std::vector<NamedPlace> places);

// The holders of a rooted snapshot's piece: SelectReplicas(piece hash, the salt of its origin, node keys, k); none
// without a 32-byte salt.
Result<std::vector<Bytes>> ArchivePieceHolders(const Bytes& piece_hash, const Bytes& salt, const std::vector<Bytes>& node_keys, size_t k);

// SHA3-256("ZBC-ARCHIVE-CHUNK" || full_file_hash || index u32 LE).
Bytes ArchiveChunkKey(const Bytes& full_file_hash, uint32_t index);

// The archive in its canonical order: by reference height (one snapshot per reference height; a
// duplicate keeps the earliest admitted). Input in any order.
std::vector<ArchivedSnapshot> CanonicalArchive(std::vector<ArchivedSnapshot> archive);
uint64_t ArchiveSize(const std::vector<ArchivedSnapshot>& canonical);
// The chunk at `position` of the canonical archive (0 <= position < ArchiveSize).
ArchiveChunk ArchiveChunkAt(const std::vector<ArchivedSnapshot>& canonical, uint64_t position);
// Every chunk of one snapshot.
std::vector<ArchiveChunk> ChunksOf(const ArchivedSnapshot& snapshot);

// The epoch's sample: min(k, size) distinct chunks drawn by the epoch seed (sync::PickSample).
std::vector<ArchiveChunk> SampleArchive(const std::vector<ArchivedSnapshot>& canonical, const Bytes& epoch_seed,
                                        size_t k = kArchiveSampleSize);

// The K holders of a chunk among `node_keys` (32-byte registered node keys), in rendezvous order: by its place, or for a
// rooted place by its piece (ArchivePieceHolders); none for a rooted place whose piece is not known.
Result<std::vector<Bytes>> ArchiveHolders(const ArchiveChunk& chunk, const std::vector<Bytes>& node_keys, size_t k);

// The epoch tally over the sampled chunks, independent of the transaction that carried each answer:
// `answers(key)` returns every (prover node key, proof) recorded for that chunk in the epoch, however
// it arrived (one SubmitStorageProof each today, one storage-proof batch per node per epoch later).
// Only the chunk's holders count. A chunk is confirmed when at least `quorum` holders agree on one
// proof (a unique majority, TallyProofs); each holder that gave the agreed proof is one honest answer.
// A silent holder or a wrong one is only left out: no score moves (call 2). A rooted place whose piece no resolution
// named has no holders: every answer to it is left out and nobody is silent (`unresolved`).
// `places`: each sampled place whose holders are known, in sample order, with each holder's outcome in holder order
// (rule storage_misses_counted, storage/duty_miss.h): its answer was the agreed one, it gave none, or it gave another.
struct ArchiveAnswer { Bytes chunk_key; Bytes node_key; };
// Rule stored_files_counted, a stored file's holder only: NotHeld, silent on a piece it never gave the agreed answer to in
// the placement period (nothing shows it ever got the bytes); NotAsked, silent on a piece past the questions one node is
// asked in a round (epoch_rules::FileAskCap). Either counts as neither asked, expected nor written, and fails nothing.
enum class HolderOutcome : uint8_t { Agreed, Silent, Other, NotHeld, NotAsked };
struct ArchivePlaceOutcome {
    Bytes chunk_key;
    bool confirmed = false;   // at least `quorum` holders agreed on one answer (TallyProofs)
    std::vector<std::pair<Bytes, HolderOutcome>> holders;
};
struct ArchiveTally {
    std::vector<ArchiveAnswer> honest;   // in sample order, then holder order
    size_t sampled = 0, confirmed = 0, silent = 0, wrong = 0, unresolved = 0;
    std::vector<ArchivePlaceOutcome> places;
};
ArchiveTally TallyArchiveSample(const std::vector<ArchiveChunk>& sample, const std::vector<Bytes>& node_keys, size_t k,
                                size_t quorum, const std::function<std::vector<ProofSubmission>(const Bytes& key)>& answers);

// The epoch's reward budget: share_ppm (clamped to 0..kArchiveRewardShareMaxPpm) millionths of the
// longevity pool's balance, rounded down; never more than the balance, never negative.
int64_t ArchiveRewardBudget(int64_t pool_balance, int64_t share_ppm);

}  // namespace storage
}  // namespace zoobc
