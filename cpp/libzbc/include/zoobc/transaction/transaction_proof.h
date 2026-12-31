// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// "Prove this transaction" (owner decision D146): a transaction older than the window a node keeps is proved by the piece
// of an archived snapshot that holds it, and the piece is proved by its path to the snapshot's root, which two thirds of
// the registry attested on the chain (the oracle fact "ZBCSNAP1:<reference height>" = "<file hash>:<pieces>:<root>", rule
// archive_pieces_by_hash; storage/snapshot_archive.h). Whoever checks a proof needs nothing but that attested value: the
// pieces, the paths and the transaction's own bytes do the rest. Node-local reading; nothing here touches consensus.
//
// A proof names one rooted archived snapshot and carries:
//   pieces   consecutive pieces of one transaction section of the snapshot (RecentTransactions, FundedTransactions or
//            EscrowedTransactions, services/snapshot_pieces.h), each with its index, its origin and its Merkle path to the
//            root (storage::VerifyPiecePath); the transaction's row lies inside the bytes of their rows read one after
//            the other (a row longer than a piece is spread over full pieces, so a row may need more than one)
//   before   the piece just before the first, with its path, unless the first is piece 0: it shows that the first piece
//            begins a row. A piece ends in the middle of a row only when it is a full piece (exactly kMaxBodyBytes of
//            rows) of the same part (PartCutter::Row), so `before` either belongs to another part or holds fewer bytes.
//            Without it a piece that continues a long row (an escrow's instruction, up to 128,000 bytes of the sender's
//            own choosing) could be read from its first byte as rows the snapshot never held.
//
// The check (Verify): the snapshot named is the attested one (file hash, piece count, root); every piece hashes to the
// leaf its path proves at its index; the pieces follow each other and are of one transaction section; `before` ends a
// row; the rows parse, and one of them is the transaction: its fields rebuild bytes that hash to the transaction's hash
// (util::TransactionUtil::CalculateTransactionHash), the hash asked for. What a proof shows: the snapshot the registry
// attested holds this transaction, mined at the block height its row names (at or below the snapshot's height). What it
// does not show: the block's other contents, or that the sender signed it (the signature is in the row; checking it
// needs the chain's genesis hash, signing v2).
#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <vector>

#include "nlohmann/json.hpp"
#include "zoobc/common/result.h"
#include "zoobc/model/transaction.h"

namespace zoobc {
namespace transaction {
namespace tx_proof {

using Bytes = std::vector<uint8_t>;

// The sections of a snapshot whose rows are transactions (go_snapshot_service.cpp: the same columns in each).
bool IsTransactionSection(const std::string& part);

// A rooted snapshot of the archive, as the chain attests it.
struct Attested {
    uint32_t reference_height = 0;
    Bytes full_file_hash;        // 32 bytes
    uint32_t piece_count = 0;
    Bytes piece_root;            // 32 bytes
    uint32_t admitted_height = 0;   // the block whose oracle step resolved the attestation (information, not checked)
};

struct ProofPiece {
    uint32_t index = 0, origin = 0;
    Bytes bytes;                 // the piece: CBOR [part name, rows]
    std::vector<Bytes> path;     // its Merkle path to the root
};

struct Proof {
    Attested snapshot;
    std::string part;                    // the section the pieces belong to
    std::optional<ProofPiece> before;    // the piece before the first (absent only when the first is piece 0)
    std::vector<ProofPiece> pieces;      // consecutive, the transaction's row inside
};

struct Proved {
    model::Transaction transaction;      // rebuilt from its row; its hash is the one asked for
    uint32_t block_height = 0;
    Bytes piece_hash;                    // the hash of the first piece of the proof
};

// Checks `proof` for the transaction `tx_hash` against `attested`, the snapshot as the caller's own source (the nodes it
// trusts) gives it. Every failure says which check failed; nothing is assumed of the prover.
Result<Proved> Verify(const Proof& proof, const Bytes& tx_hash, const Attested& attested);

// The proof as the node's route gives it and the CLI reads it back (hex strings, lower case).
nlohmann::json ToJson(const Proof& proof);
Result<Proof> FromJson(const nlohmann::json& j);
nlohmann::json AttestedJson(const Attested& a);
// The attested snapshot from a node's GET /api/v1/archive/snapshots/:height (or the "snapshot" of a proof).
Result<Attested> AttestedFromJson(const nlohmann::json& j);

// Whose word the root rests on (ARCR70 H1). A proof is only as good as the attested root it is checked against, and a
// node that sends a proof can send a root of its own making for it: the root must come from other nodes. One attester's
// answer: the name the user gave, the addresses that name resolves to (the caller resolves them; every loopback address
// is written "loopback": one machine), the chain it says it is on (its genesis hash) and the snapshot it attests.
struct Attestation {
    std::string host;                     // the name as given (for the answer's text)
    std::vector<std::string> addresses;   // what it resolves to; empty = did not resolve
    std::string genesis_hex;              // 64 hex, lower case
    Attested value;
};
struct Agreement {
    Attested value;
    std::vector<std::string> hosts;   // one name per distinct machine, in the order asked
};
constexpr size_t kMinAttestingHosts = 2;
// The root at least `min_hosts` distinct machines other than the prover attest alike, each on the chain
// `expected_genesis_hex` names. Machines are told apart by ADDRESS (ARCR70's re-read): an attester sharing any address
// with the prover is the prover; two attesters sharing any address are one machine; all of loopback is one machine; a name
// that did not resolve is refused. An answer on another chain, or for another snapshot than the others, refuses the
// whole. What this check is: it stops one machine counted twice by mistake. What it is not: it cannot tell a node's IPv4
// from its IPv6, nor two machines of one operator; the answer rests on nodes the user chose because he trusts them.
Result<Agreement> Agree(const std::vector<Attestation>& answers, const std::vector<std::string>& prover_addresses,
                        const std::string& expected_genesis_hex, size_t min_hosts = kMinAttestingHosts);
// The host of a URL ("https://a.b:443/x" -> "a.b", "http://[::1]:80" -> "::1"), lower case; empty when it has none.
std::string HostOf(const std::string& url);

// Building a proof (the node). `hashes` and `origins` are the snapshot's piece list as the root proves it (the node's
// ArchiveKeeper works them out); `piece(i)` the bytes of piece i, checked here against hashes[i].
struct Source {
    Attested snapshot;
    std::vector<Bytes> hashes;
    std::vector<uint32_t> origins;
    std::function<Result<Bytes>(uint32_t index)> piece;
};
// The proof of `tx_hash` from this snapshot, found by its block height `height` (a section's rows go by block height,
// so the pieces are searched by halves: a few pieces fetched, never the whole snapshot). nullopt: the snapshot does not
// hold the transaction. An error: a piece could not be had or is not what the list names.
Result<std::optional<Proof>> Build(const Source& source, const Bytes& tx_hash, uint32_t height);

}  // namespace tx_proof
}  // namespace transaction
}  // namespace zoobc
