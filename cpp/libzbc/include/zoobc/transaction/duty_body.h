// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Rule duty_body_bounded (bundle 604, the second reading of 0.6.4): what a fee-free node duty's body may hold.
//
// A duty declares a fee of exactly zero (TransactionValidator::DeclaresExactlyZeroFee) and the duty lane takes it first
// in every block, so none of its bytes is paid. Its body is the kind's layout and nothing more, at most the layout's
// largest size. Seven kinds were already held to that by their own checks (a roll call is empty, a liveness attestation
// 36 bytes, a fee-vote commitment 32, a storage proof 72, a proof batch its proofs, an equivocation report its two
// signed headers, a spine equivocation report one header and its two signatures) and an eighth is since 0.7.2 (a fee-vote
// reveal, 44); two read a length-prefixed layout and accepted any bytes after it, up to the 65,536 bytes of any body: a
// parameter vote and an attestation. From the rule's height a duty whose body is longer than its kind's largest, or carries a byte after its
// layout, is not valid in a block; below it, as before.
//
// The largest bodies, field by field:
//   RollCall                0: the signature is the answer
//   QueueAttendance        36: block height 4 + block hash 32 (an active node's liveness attestation)
//   FeeVoteCommitment      32: the commitment hash
//   FeeVoteReveal          44: recent block hash 32 + height 4 + vote 8
//   SetConsensusParam     140: name length 4 + a name of at most 128 bytes (the validator's cap) + value 8
//   AttestEvent         4,304: id length 4 + id + value length 4 + value, each by the event's prefix:
//                              a bridge event (ZBRDEP*, ZBWDR1, ZBRCF2, ZBKEY2, ZBCOM2, ZBREL2): an id of at most 200 bytes
//                              and a value of at most 4,096 (bridge_v2::kMaxEventIdBytes, kMaxEventValueBytes: a bitcoin
//                              release with many inputs' signatures, a committee of 15), so 4,304;
//                              a release vote (ZBCREL1): an id of at most 269 bytes ("ZBCREL1:veto:" and a version of at
//                              most 256, RegisterRelease's cap) and a value of at most 64 (the voters' agreed word, "1"
//                              in the guide), so 341;
//                              an archive snapshot (ZBCSNAP1): "ZBCSNAP1:" and a height (19) and "<hash hex>:<chunks>"
//                              (75), its one form (storage::ParseArchiveEvent), so 102; under rule archive_pieces_by_hash
//                              ":<root hex>" more (140), so 167;
//                              under rule archive_pieces_by_hash a resolution (ZBCPLACE1): "ZBCPLACE1:<epoch>:<height>:
//                              <first index>" (39: two u32 and an index below 2^22) and its places, each "<index>:<piece
//                              hash hex>:<path hex>" with at most 22 hashes of path (1,481), joined by ';', at most 64 of
//                              them in 4,096 bytes (an attestation's largest value), storage::ParsePlaceEvent, so 4,143.
//   EquivocationReport    5,258: two of (length 4 + the signed header 204 + a typed signature of at most 2,421)
//   SpineEquivocationReport 5,086: spine height 4 + key hash 32 + length 4 + header 204 + two typed signatures of at most 2,421
//   SubmitStorageProof     72: piece id 32 + epoch 8 + proof 32
//   SubmitStorageProofBatch 64,010: epoch 8 + count 2 + at most 1,000 proofs of 64 bytes (batch::kMaxStorageProofs)
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>
#include "zoobc/common/types.h"
#include "zoobc/transaction/protocol_event_ids.h"

namespace zoobc {
namespace transaction {
namespace duty_body {

constexpr size_t kTypedSignatureMaxBytes = 1 + 2420;             // an ML-DSA-44 node signature with its type byte
constexpr size_t kVoteNameMaxBytes = 128;                       // SetConsensusParam's name cap (the validator's)
constexpr size_t kBridgeEventIdMaxBytes = 200;                  // bridge_v2::kMaxEventIdBytes
constexpr size_t kBridgeEventValueMaxBytes = 4096;              // bridge_v2::kMaxEventValueBytes
constexpr size_t kReleaseVersionMaxBytes = 256;                 // RegisterRelease's version cap (the validator's)
constexpr size_t kReleaseEventIdMaxBytes = 13 + kReleaseVersionMaxBytes;   // "ZBCREL1:veto:" and the longest version: 269
constexpr size_t kReleaseVoteValueMaxBytes = 64;                // the voters' agreed word
constexpr size_t kArchiveEventIdMaxBytes = storage::kArchiveEventIdMaxBytes;         // "ZBCSNAP1:" and a u32 height: 19
constexpr size_t kArchiveEventValueMaxBytes = storage::kArchiveEventValueMaxBytes;   // the file hash in hex, ':', a u32 count: 75
constexpr size_t kRootedEventValueMaxBytes = storage::kRootedEventValueMaxBytes;     // ... and ':' with the root in hex: 140
constexpr size_t kPlaceEventIdMaxBytes = storage::kPlaceEventIdMaxBytes;             // a place's id: 39
constexpr size_t kPlaceEventValueMaxBytes = storage::kPlaceEventValueMaxBytes;       // a resolution's places: 4,096

// Rule duty_block_budget (bundle 605): the signed bytes the fee-free duties of one block take together, a quarter of the
// block's byte ceiling (max_block_size_bytes, a genesis value: 524,288 on the devnet, the testnet and the mainnet
// template, so 131,072). What it rests on (measured on the live devnet on 2026-11-21, blocks 22,760 to 24,420): its twelve
// registry nodes put at most 22,418 duty bytes in one block (twelve proof batches of up to 2,643 bytes and an
// attestation), 5,324 a block on average. A chain of 100 registry nodes whose stored pieces outnumber the sample (each
// node answers about 500 pieces an epoch, storage::epoch_rules::kSampledProofsPerNode) sends 100 reveal batches of about
// 32,148 bytes (Ed25519 node keys; 34,504 with ML-DSA-44) into a 240-block epoch's 59-block reveal window: three or four
// a block. A full batch of 1,000 proofs is 64,148 signed bytes, twice in a block, or 66,504, once. What keeps every
// batch inside the window at any registry size is the per-node cap (storage::epoch_rules::PerNodeAnswerCap), which
// counts the longest signature for every node: 984 answers at 100 nodes on 240-block rounds, 118 on 40-block rounds.
constexpr uint64_t kBlockBudgetDivisor = 4;
inline uint64_t BlockBudget(uint64_t max_block_bytes) { return max_block_bytes / kBlockBudgetDivisor; }

// The longest id and value an attestation of a protocol event may carry as a duty, by the event's prefix; `by_hash`: rule
// archive_pieces_by_hash is active (the rooted archive value, a place's piece).
struct EventLimits { size_t id; size_t value; };
inline EventLimits AttestLimits(const std::string& event_id, bool by_hash = false) {
    if (event_id.rfind(storage::kArchiveEventPrefix, 0) == 0)
        return {kArchiveEventIdMaxBytes, by_hash ? kRootedEventValueMaxBytes : kArchiveEventValueMaxBytes};
    if (by_hash && storage::IsPlaceEvent(event_id)) return {kPlaceEventIdMaxBytes, kPlaceEventValueMaxBytes};
    if (event_id.rfind(consensus::release_governance::PREFIX, 0) == 0) return {kReleaseEventIdMaxBytes, kReleaseVoteValueMaxBytes};
    return {kBridgeEventIdMaxBytes, kBridgeEventValueMaxBytes};
}

// The largest body a fee-free duty of kind `t` may carry; nullopt for a kind that is never a duty.
inline std::optional<size_t> MaxBytes(TransactionType t) {
    switch (t) {
        case TransactionType::RollCall: return 0;
        case TransactionType::QueueAttendance: return 4 + 32;
        case TransactionType::FeeVoteCommitment: return 32;
        case TransactionType::FeeVoteReveal: return 32 + 4 + 8;
        case TransactionType::SetConsensusParam: return 4 + kVoteNameMaxBytes + 8;
        case TransactionType::AttestEvent: return 4 + kBridgeEventIdMaxBytes + 4 + kBridgeEventValueMaxBytes;
        case TransactionType::EquivocationReport: return 2 * (4 + 204 + kTypedSignatureMaxBytes);
        case TransactionType::SpineEquivocationReport: return 4 + 32 + 4 + 204 + 2 * kTypedSignatureMaxBytes;
        case TransactionType::SubmitStorageProof: return 32 + 8 + 32;
        case TransactionType::SubmitStorageProofBatch: return 8 + 2 + 1000 * 64;
        default: return std::nullopt;
    }
}

inline uint32_t ReadU32(const std::vector<uint8_t>& b, size_t p) {
    return static_cast<uint32_t>(b[p]) | (static_cast<uint32_t>(b[p + 1]) << 8) | (static_cast<uint32_t>(b[p + 2]) << 16) |
           (static_cast<uint32_t>(b[p + 3]) << 24);
}

// The bytes the layout of a length-prefixed kind reads from the start of `body` (a parameter vote, an attestation);
// nullopt for another kind or a body too short to name its lengths (its own check refuses that).
inline std::optional<uint64_t> LayoutBytes(TransactionType t, const std::vector<uint8_t>& b) {
    switch (t) {
        case TransactionType::SetConsensusParam:
            if (b.size() < 4) return std::nullopt;
            return 4ull + ReadU32(b, 0) + 8;
        case TransactionType::AttestEvent: {
            if (b.size() < 4) return std::nullopt;
            const uint64_t id = ReadU32(b, 0);
            if (b.size() < 8 + id) return std::nullopt;
            return 8 + id + ReadU32(b, static_cast<size_t>(4 + id));
        }
        default:
            return std::nullopt;
    }
}

// Why the body of a fee-free duty of kind `t` is refused under rule duty_body_bounded; "" when it is within its kind.
// `by_hash`: rule archive_pieces_by_hash is active at the block (AttestLimits).
inline std::string Problem(TransactionType t, const std::vector<uint8_t>& body, bool by_hash = false) {
    const auto max = MaxBytes(t);
    if (!max) return "";
    const std::string kind = TransactionTypeToString(t);
    if (body.size() > *max)
        return "a fee-free node duty's body is at most " + std::to_string(*max) + " bytes for " + kind + ", this one is " +
               std::to_string(body.size()) + " (rule duty_body_bounded)";
    const auto layout = LayoutBytes(t, body);
    if (layout && *layout != body.size())
        return "a fee-free node duty's body is exactly its layout: " + kind + " reads " + std::to_string(*layout) +
               " bytes and this body is " + std::to_string(body.size()) + " (rule duty_body_bounded)";
    if (t == TransactionType::AttestEvent && layout) {
        const uint32_t id_len = ReadU32(body, 0), value_len = ReadU32(body, 4 + id_len);
        const std::string id(body.begin() + 4, body.begin() + 4 + id_len);
        const EventLimits lim = AttestLimits(id, by_hash);
        if (id_len > lim.id || value_len > lim.value)
            return "a fee-free attestation of this event holds an id of at most " + std::to_string(lim.id) + " bytes and a value of at most " +
                   std::to_string(lim.value) + "; this one " + std::to_string(id_len) + " and " + std::to_string(value_len) + " (rule duty_body_bounded)";
    }
    return "";
}

}  // namespace duty_body
}  // namespace transaction
}  // namespace zoobc
