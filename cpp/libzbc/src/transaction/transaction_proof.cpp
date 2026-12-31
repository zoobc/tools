// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "zoobc/transaction/transaction_proof.h"

#include <algorithm>
#include <map>

#include "zoobc/crypto/hash.h"
#include "zoobc/services/snapshot_pieces.h"
#include "zoobc/storage/snapshot_archive.h"
#include "zoobc/util/transaction_util.h"

namespace zoobc {
namespace transaction {
namespace tx_proof {

namespace {

using json = nlohmann::json;
constexpr size_t kMaxBody = services::pieces::kMaxBodyBytes;
// A transaction row is a map of scalars and byte strings; a row's escrow and message are byte strings. Nested no deeper.
constexpr size_t kMaxDepth = 4;

Error Bad(const std::string& why) { return Error{ErrorCode::ValidationError, "transaction proof: " + why}; }

std::string Hex(const Bytes& b) {
    static const char* d = "0123456789abcdef";
    std::string o;
    o.reserve(b.size() * 2);
    for (uint8_t c : b) { o += d[c >> 4]; o += d[c & 15]; }
    return o;
}
bool Unhex(const std::string& s, Bytes& out) {
    if (s.size() % 2) return false;
    out.clear();
    out.reserve(s.size() / 2);
    auto v = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
    for (size_t i = 0; i < s.size(); i += 2) {
        const int a = v(s[i]), b = v(s[i + 1]);
        if (a < 0 || b < 0) return false;
        out.push_back(static_cast<uint8_t>(a * 16 + b));
    }
    return true;
}

// A CBOR head at `p` (definite lengths only, as the snapshot writes them).
bool Head(const uint8_t* d, size_t n, size_t& p, uint8_t& major, uint64_t& v) {
    if (p >= n) return false;
    const uint8_t ib = d[p++];
    major = ib >> 5;
    const uint8_t ai = ib & 31;
    if (ai < 24) { v = ai; return true; }
    const int k = ai == 24 ? 1 : ai == 25 ? 2 : ai == 26 ? 4 : ai == 27 ? 8 : 0;
    if (k == 0 || n - p < static_cast<size_t>(k)) return false;
    v = 0;
    for (int i = 0; i < k; ++i) v = (v << 8) | d[p++];
    return true;
}
// The end of the CBOR item at `p`: 0 when it is not whole within `n` bytes, SIZE_MAX when it is malformed.
size_t ItemEnd(const uint8_t* d, size_t n, size_t p, size_t depth = 0) {
    uint8_t major = 0;
    uint64_t v = 0;
    if (p >= n) return 0;
    const size_t at = p;
    if (!Head(d, n, p, major, v)) {
        // a head cut off by the end of the bytes, or one this format never writes
        const uint8_t ai = d[at] & 31;
        return (ai >= 28) ? SIZE_MAX : 0;
    }
    switch (major) {
        case 0: case 1: case 7: return p;
        case 2: case 3: return (n - p < v) ? 0 : p + static_cast<size_t>(v);
        case 4: case 5: case 6: {
            if (depth >= kMaxDepth) return SIZE_MAX;
            const uint64_t items = major == 4 ? v : major == 5 ? v * 2 : 1;
            if (major == 5 && v > (UINT64_MAX >> 1)) return SIZE_MAX;
            for (uint64_t i = 0; i < items; ++i) {
                const size_t e = ItemEnd(d, n, p, depth + 1);
                if (e == 0 || e == SIZE_MAX) return e;
                p = e;
            }
            return p;
        }
    }
    return SIZE_MAX;
}

// A piece: CBOR [part name, rows].
struct Piece {
    std::string part;
    Bytes body;
};
Result<Piece> ReadPiece(const Bytes& b) {
    size_t p = 0;
    uint8_t major = 0;
    uint64_t v = 0;
    Piece out;
    if (!Head(b.data(), b.size(), p, major, v) || major != 4 || v != 2) return Bad("a piece is not a pair");
    if (!Head(b.data(), b.size(), p, major, v) || major != 3 || v > services::pieces::kMaxPartNameBytes || b.size() - p < v)
        return Bad("a piece has no part name");
    out.part.assign(reinterpret_cast<const char*>(b.data() + p), static_cast<size_t>(v));
    p += static_cast<size_t>(v);
    if (!Head(b.data(), b.size(), p, major, v) || major != 2 || b.size() - p != v) return Bad("a piece's rows are not its last bytes");
    out.body.assign(b.begin() + static_cast<long>(p), b.end());
    return out;
}

int64_t Int(const json& r, const char* k) {
    auto it = r.find(k);
    if (it == r.end() || !it->is_number_integer()) return 0;
    return it->is_number_unsigned() ? static_cast<int64_t>(it->get<uint64_t>()) : it->get<int64_t>();
}
Bytes Bin(const json& r, const char* k) {
    auto it = r.find(k);
    if (it == r.end()) return {};
    if (it->is_binary()) return Bytes(it->get_binary().begin(), it->get_binary().end());
    if (it->is_string()) { const auto& s = it->get_ref<const std::string&>(); return Bytes(s.begin(), s.end()); }
    return {};
}

// A section's row as the transaction it is (the columns of go_snapshot_service.cpp EncodeTransactionRow, read as
// SpineFastSync and Blockchain's TransactionFromRow read them).
Result<model::Transaction> RowTransaction(const json& r) {
    if (!r.is_object()) return Bad("a row is not a map");
    model::Transaction tx;
    tx.id = Int(r, "ID");
    tx.block_id = Int(r, "BlockID");
    tx.height = static_cast<uint32_t>(Int(r, "BlockHeight"));
    tx.sender_account_address = Bin(r, "SenderAccountAddress");
    tx.recipient_account_address = Bin(r, "RecipientAccountAddress");
    tx.transaction_type = static_cast<TransactionType>(Int(r, "TransactionType"));
    tx.fee = Int(r, "Fee");
    tx.timestamp = Int(r, "Timestamp");
    tx.transaction_hash = Bin(r, "TransactionHash");
    tx.transaction_body_length = static_cast<uint32_t>(Int(r, "TransactionBodyLength"));
    tx.transaction_body_bytes = Bin(r, "TransactionBodyBytes");
    tx.signature = Bin(r, "Signature");
    tx.version = static_cast<uint32_t>(Int(r, "Version"));
    tx.transaction_index = static_cast<uint32_t>(Int(r, "TransactionIndex"));
    tx.multisig_child = Int(r, "MultisigChild") != 0;
    tx.message = Bin(r, "Message");
    if (tx.version >= util::TransactionUtil::TX_VERSION_SURVIVAL) tx.survival = Int(r, "Survival");
    if (tx.version >= util::TransactionUtil::TX_VERSION_EXPIRY) tx.expiry = static_cast<uint32_t>(Int(r, "Expiry"));
    const Bytes escrow = Bin(r, "EscrowBytes");
    if (!escrow.empty()) {
        size_t off = 0;
        auto parsed = util::TransactionUtil::ParseEscrowBytes(escrow, off);
        if (parsed.IsErr()) return Bad("a row's escrow does not parse");
        tx.escrow = parsed.Value();
    }
    return tx;
}

// The rows of `body` from offset `from`: each whole item, decoded; `cut` tells whether the bytes end inside a row.
struct Rows {
    std::vector<json> rows;
    bool cut = false;
};
Result<Rows> ReadRows(const Bytes& body) {
    Rows out;
    size_t p = 0;
    while (p < body.size()) {
        const size_t e = ItemEnd(body.data(), body.size(), p);
        if (e == SIZE_MAX) return Bad("the rows are not CBOR items");
        if (e == 0) { out.cut = true; break; }
        try {
            out.rows.push_back(json::from_cbor(body.begin() + static_cast<long>(p), body.begin() + static_cast<long>(e)));
        } catch (const std::exception& ex) {
            return Bad(std::string("a row does not decode: ") + ex.what());
        }
        p = e;
    }
    return out;
}

bool Same(const Attested& a, const Attested& b) {
    return a.reference_height == b.reference_height && a.full_file_hash == b.full_file_hash && a.piece_count == b.piece_count &&
           a.piece_root == b.piece_root;
}

}  // namespace

bool IsTransactionSection(const std::string& part) {
    return part == "RecentTransactions" || part == "FundedTransactions" || part == "EscrowedTransactions";
}

Result<Proved> Verify(const Proof& proof, const Bytes& tx_hash, const Attested& attested) {
    if (tx_hash.size() != 32) return Bad("the transaction hash is not 32 bytes");
    if (attested.full_file_hash.size() != 32 || attested.piece_root.size() != 32 || attested.piece_count == 0)
        return Bad("the attested snapshot has no root (a snapshot below rule archive_pieces_by_hash cannot prove a transaction)");
    if (!Same(proof.snapshot, attested))
        return Bad("the proof names another snapshot than the attested one (height " + std::to_string(proof.snapshot.reference_height) +
                   ", root " + Hex(proof.snapshot.piece_root) + "; attested: height " + std::to_string(attested.reference_height) +
                   ", root " + Hex(attested.piece_root) + ")");
    if (!IsTransactionSection(proof.part)) return Bad("the part " + proof.part + " holds no transactions");
    if (proof.pieces.empty()) return Bad("no piece");
    auto checked = [&](const ProofPiece& p, const char* what) -> Result<Piece> {
        if (p.index >= attested.piece_count) return Bad(std::string(what) + " has an index beyond the snapshot's pieces");
        auto h = crypto::Hash::SHA3_256(p.bytes);
        if (h.IsErr()) return Bad("cannot hash a piece");
        if (!storage::VerifyPiecePath(attested.piece_root, attested.piece_count, p.index, h.Value(), p.origin, p.path))
            return Bad(std::string(what) + " (index " + std::to_string(p.index) + ") is not proved by its path to the attested root");
        return ReadPiece(p.bytes);
    };
    // The first piece begins a row: it is the snapshot's first, or the piece before it ends one.
    const uint32_t first = proof.pieces.front().index;
    if (first > 0) {
        if (!proof.before) return Bad("the piece before the first is missing: nothing shows that the first piece begins a row");
        if (proof.before->index + 1 != first) return Bad("the piece before is not the one just before the first");
        auto b = checked(*proof.before, "the piece before");
        if (b.IsErr()) return Error{b.GetError()};
        if (b.Value().part == proof.part && b.Value().body.size() >= kMaxBody)
            return Bad("the piece before is a full piece of the same section: the first piece may continue a row");
    }
    Bytes rows;
    for (size_t i = 0; i < proof.pieces.size(); ++i) {
        if (proof.pieces[i].index != first + i) return Bad("the pieces do not follow each other");
        auto p = checked(proof.pieces[i], "a piece");
        if (p.IsErr()) return Error{p.GetError()};
        if (p.Value().part != proof.part) return Bad("a piece belongs to " + p.Value().part + ", not to " + proof.part);
        rows.insert(rows.end(), p.Value().body.begin(), p.Value().body.end());
    }
    auto read = ReadRows(rows);
    if (read.IsErr()) return Error{read.GetError()};
    for (const auto& r : read.Value().rows) {
        if (Bin(r, "TransactionHash") != tx_hash) continue;
        auto tx = RowTransaction(r);
        if (tx.IsErr()) return Error{tx.GetError()};
        auto h = util::TransactionUtil::CalculateTransactionHash(tx.Value());
        if (h.IsErr() || h.Value() != tx_hash) return Bad("the row of the transaction does not rebuild bytes that hash to its hash");
        if (tx.Value().height > attested.reference_height) return Bad("the row names a block above the snapshot's height");
        Proved out;
        out.transaction = tx.Value();
        out.transaction.transaction_hash = tx_hash;
        out.block_height = tx.Value().height;
        auto ph = crypto::Hash::SHA3_256(proof.pieces.front().bytes);
        if (ph.IsOk()) out.piece_hash = ph.Value();
        return out;
    }
    return Bad("the transaction is not among the rows of the pieces");
}

std::string HostOf(const std::string& url) {
    std::string u = url;
    const auto scheme = u.find("://");
    if (scheme != std::string::npos) u = u.substr(scheme + 3);
    const auto slash = u.find('/');
    if (slash != std::string::npos) u = u.substr(0, slash);
    const auto at = u.rfind('@');
    if (at != std::string::npos) u = u.substr(at + 1);
    std::string host;
    if (!u.empty() && u[0] == '[') {
        const auto close = u.find(']');
        host = close == std::string::npos ? std::string() : u.substr(1, close - 1);
    } else {
        host = u.substr(0, u.find(':'));
    }
    std::transform(host.begin(), host.end(), host.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return host;
}

Result<Agreement> Agree(const std::vector<Attestation>& answers, const std::vector<std::string>& prover_addresses,
                        const std::string& expected_genesis_hex, size_t min_hosts) {
    std::string want = expected_genesis_hex;
    std::transform(want.begin(), want.end(), want.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (want.size() != 64) return Bad("the chain is not named: give its genesis hash (--genesis) or its name (--network)");
    auto overlap = [](const std::vector<std::string>& x, const std::vector<std::string>& y) {
        for (const auto& a : x)
            if (std::find(y.begin(), y.end(), a) != y.end()) return true;
        return false;
    };
    Agreement out;
    bool first = true;
    std::vector<std::vector<std::string>> machines;   // the addresses of each distinct witness machine counted
    for (const auto& a : answers) {
        if (a.addresses.empty()) return Bad("the name " + a.host + " does not resolve: a witness must be a machine");
        std::string g = a.genesis_hex;
        std::transform(g.begin(), g.end(), g.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
        if (g != want) return Bad("the node at " + a.host + " is on another chain (genesis " + (g.empty() ? std::string("not given") : g) + ")");
        if (first) { out.value = a.value; first = false; }
        else if (!Same(a.value, out.value) || a.value.full_file_hash != out.value.full_file_hash)
            return Bad("the nodes asked do not attest the same snapshot (" + a.host + " differs)");
        if (overlap(a.addresses, prover_addresses)) continue;   // the prover is not its own witness, under any name
        bool counted = false;
        for (auto& m : machines)
            if (overlap(a.addresses, m)) { m.insert(m.end(), a.addresses.begin(), a.addresses.end()); counted = true; break; }
        if (counted) continue;                                  // the same machine under another name
        machines.push_back(a.addresses);
        out.hosts.push_back(a.host);
    }
    if (out.hosts.size() < min_hosts)
        return Bad("the root rests on " + std::to_string(out.hosts.size()) + " machine(s) other than the one that sent the proof (told apart by "
                   "address; all of loopback is one); " + std::to_string(min_hosts) + " are needed (--attested-by: nodes you trust, on distinct machines)");
    return out;
}

json AttestedJson(const Attested& a) {
    return json{{"reference_height", a.reference_height}, {"full_file_hash", Hex(a.full_file_hash)}, {"piece_count", a.piece_count},
                {"piece_root", Hex(a.piece_root)}, {"admitted_height", a.admitted_height}};
}

Result<Attested> AttestedFromJson(const json& j) {
    try {
        if (!j.is_object()) return Bad("the attested snapshot is not an object");
        Attested a;
        a.reference_height = j.at("reference_height").get<uint32_t>();
        a.piece_count = j.at("piece_count").get<uint32_t>();
        if (!Unhex(j.at("full_file_hash").get<std::string>(), a.full_file_hash) || a.full_file_hash.size() != 32)
            return Bad("full_file_hash is not 64 hex");
        if (!Unhex(j.value("piece_root", std::string()), a.piece_root) || a.piece_root.size() != 32)
            return Bad("the snapshot has no piece root (a snapshot below rule archive_pieces_by_hash cannot prove a transaction)");
        a.admitted_height = j.value("admitted_height", 0u);
        return a;
    } catch (const std::exception& e) {
        return Bad(std::string("the attested snapshot is malformed: ") + e.what());
    }
}

namespace {
json PieceJson(const ProofPiece& p) {
    json path = json::array();
    for (const auto& h : p.path) path.push_back(Hex(h));
    return json{{"index", p.index}, {"origin", p.origin}, {"piece", Hex(p.bytes)}, {"path", path}};
}
Result<ProofPiece> PieceFromJson(const json& j) {
    ProofPiece p;
    p.index = j.at("index").get<uint32_t>();
    p.origin = j.at("origin").get<uint32_t>();
    if (!Unhex(j.at("piece").get<std::string>(), p.bytes) || p.bytes.empty()) return Bad("a piece is not hex");
    const auto& path = j.at("path");
    if (!path.is_array() || path.size() > storage::kPiecePathMaxDepth) return Bad("a path is not a list of at most 22 hashes");
    for (const auto& h : path) {
        Bytes b;
        if (!h.is_string() || !Unhex(h.get<std::string>(), b) || b.size() != 32) return Bad("a path holds a hash that is not 64 hex");
        p.path.push_back(std::move(b));
    }
    return p;
}
}  // namespace

json ToJson(const Proof& proof) {
    json pieces = json::array();
    for (const auto& p : proof.pieces) pieces.push_back(PieceJson(p));
    json j{{"proof_format", 1}, {"snapshot", AttestedJson(proof.snapshot)}, {"part", proof.part}, {"pieces", pieces}};
    j["before"] = proof.before ? PieceJson(*proof.before) : json(nullptr);
    // For a reader: the first piece's hash and the root (Verify reads neither; it recomputes the one and is given the other).
    if (!proof.pieces.empty()) {
        auto h = crypto::Hash::SHA3_256(proof.pieces.front().bytes);
        if (h.IsOk()) j["piece_hash"] = Hex(h.Value());
    }
    j["piece_root"] = Hex(proof.snapshot.piece_root);
    return j;
}

Result<Proof> FromJson(const json& j) {
    try {
        if (!j.is_object() || j.value("proof_format", 0) != 1) return Bad("not a proof of format 1");
        Proof p;
        auto a = AttestedFromJson(j.at("snapshot"));
        if (a.IsErr()) return Error{a.GetError()};
        p.snapshot = a.Value();
        p.part = j.at("part").get<std::string>();
        if (j.contains("before") && !j["before"].is_null()) {
            auto b = PieceFromJson(j["before"]);
            if (b.IsErr()) return Error{b.GetError()};
            p.before = b.Value();
        }
        const auto& list = j.at("pieces");
        if (!list.is_array() || list.empty() || list.size() > 64) return Bad("a proof carries 1 to 64 pieces");
        for (const auto& e : list) {
            auto q = PieceFromJson(e);
            if (q.IsErr()) return Error{q.GetError()};
            p.pieces.push_back(q.Value());
        }
        return p;
    } catch (const std::exception& e) {
        return Bad(std::string("the proof is malformed: ") + e.what());
    }
}

// ---- building ----

namespace {
struct Builder {
    const Source& src;
    std::map<uint32_t, Piece> cache;
    std::map<uint32_t, Bytes> raw;

    Result<const Piece*> Get(uint32_t i) {
        auto it = cache.find(i);
        if (it != cache.end()) return &it->second;
        if (i >= src.hashes.size()) return Bad("piece " + std::to_string(i) + " is beyond the snapshot's list");
        auto b = src.piece(i);
        if (b.IsErr()) return Error{b.GetError().code, "piece " + std::to_string(i) + " of the snapshot of height " +
                                                       std::to_string(src.snapshot.reference_height) + ": " + b.GetError().message};
        auto h = crypto::Hash::SHA3_256(b.Value());
        if (h.IsErr() || h.Value() != src.hashes[i]) return Error{ErrorCode::HashMismatch, "piece " + std::to_string(i) + " is not the piece its list names"};
        auto p = ReadPiece(b.Value());
        if (p.IsErr()) return Error{p.GetError()};
        raw[i] = b.Value();
        return &(cache[i] = p.Value());
    }
    // Does piece i (of `part`, which starts at `first`) begin a row?
    Result<bool> Begins(uint32_t i, uint32_t first, const std::string& part) {
        if (i == first || i == 0) return true;
        auto prev = Get(i - 1);
        if (prev.IsErr()) return Error{prev.GetError()};
        return prev.Value()->part != part || prev.Value()->body.size() < kMaxBody;
    }
    // The block height of the first row that begins in piece i (which begins a row), reading on into the next pieces
    // of the part for a row longer than a piece.
    Result<int64_t> FirstHeight(uint32_t i, uint32_t end) {
        Bytes rows;
        for (uint32_t k = i; k < end; ++k) {
            auto p = Get(k);
            if (p.IsErr()) return Error{p.GetError()};
            rows.insert(rows.end(), p.Value()->body.begin(), p.Value()->body.end());
            const size_t e = ItemEnd(rows.data(), rows.size(), 0);
            if (e == SIZE_MAX) return Bad("the rows of piece " + std::to_string(i) + " are not CBOR");
            if (e == 0) continue;
            try {
                return Int(json::from_cbor(rows.begin(), rows.begin() + static_cast<long>(e)), "BlockHeight");
            } catch (const std::exception&) {
                return Bad("a row of piece " + std::to_string(i) + " does not decode");
            }
        }
        return Bad("a row of piece " + std::to_string(i) + " runs past its part");
    }
    ProofPiece Proved(uint32_t i) {
        ProofPiece p;
        p.index = i;
        p.origin = src.origins[i];
        p.bytes = raw[i];
        p.path = storage::PiecePath(src.hashes, src.origins, i);
        return p;
    }
};

// The parts of the snapshot in piece order: (name, first piece, pieces), from its trailer (its last piece).
Result<std::vector<std::tuple<std::string, uint32_t, uint32_t>>> Parts(Builder& b) {
    const uint32_t last = static_cast<uint32_t>(b.src.hashes.size() - 1);
    auto t = b.Get(last);
    if (t.IsErr()) return Error{t.GetError()};
    if (t.Value()->part != services::pieces::kTrailer) return Bad("the snapshot's last piece is not its trailer (not a snapshot of pieces)");
    json doc;
    try {
        doc = json::from_cbor(t.Value()->body);
    } catch (const std::exception& e) {
        return Bad(std::string("the trailer is not CBOR: ") + e.what());
    }
    std::vector<std::tuple<std::string, uint32_t, uint32_t>> out;
    uint64_t at = 0;
    if (!doc.is_object() || !doc.contains("Parts") || !doc["Parts"].is_array()) return Bad("the trailer lists no parts");
    for (const auto& e : doc["Parts"]) {
        if (!e.is_array() || e.size() != 5 || !e[1].is_string() || !e[4].is_number_unsigned()) return Bad("a part of the trailer is malformed");
        const uint64_t n = e[4].get<uint64_t>();
        if (at + n > last) return Bad("the trailer names more pieces than there are");
        out.emplace_back(e[1].get<std::string>(), static_cast<uint32_t>(at), static_cast<uint32_t>(n));
        at += n;
    }
    if (at != last) return Bad("the trailer's parts do not name every piece");
    return out;
}
}  // namespace

Result<std::optional<Proof>> Build(const Source& source, const Bytes& tx_hash, uint32_t height) {
    if (source.hashes.empty() || source.hashes.size() != source.origins.size() || !source.piece)
        return Bad("the snapshot's piece list is not known here");
    if (source.snapshot.piece_root.size() != 32) return Bad("the snapshot has no piece root");
    Builder b{source, {}, {}};
    auto parts = Parts(b);
    if (parts.IsErr()) return Error{parts.GetError()};
    for (const auto& [name, first, count] : parts.Value()) {
        if (!IsTransactionSection(name) || count == 0) continue;
        const uint32_t end = first + count;
        // The rows go by block height: the last piece that begins a row whose first row is below `height`, by halves
        // over the pieces that begin a row (a piece inside a long row is passed over).
        uint32_t lo = first, hi = end - 1;
        auto h0 = b.FirstHeight(first, end);
        if (h0.IsErr()) return Error{h0.GetError()};
        if (h0.Value() > static_cast<int64_t>(height)) continue;   // every row of the section is above the height
        while (lo < hi) {
            const uint32_t mid = lo + (hi - lo + 1) / 2;
            uint32_t m = mid;
            for (;;) {
                auto begins = b.Begins(m, first, name);
                if (begins.IsErr()) return Error{begins.GetError()};
                if (begins.Value() || m == lo) break;
                --m;
            }
            if (m == lo) {   // no piece of (lo, mid] begins a row: the next one above mid decides
                uint32_t m2 = mid + 1;
                for (; m2 <= hi; ++m2) {
                    auto begins = b.Begins(m2, first, name);
                    if (begins.IsErr()) return Error{begins.GetError()};
                    if (begins.Value()) break;
                }
                if (m2 > hi) break;
                auto h = b.FirstHeight(m2, end);
                if (h.IsErr()) return Error{h.GetError()};
                if (h.Value() < static_cast<int64_t>(height)) lo = m2; else break;
                continue;
            }
            auto h = b.FirstHeight(m, end);
            if (h.IsErr()) return Error{h.GetError()};
            if (h.Value() < static_cast<int64_t>(height)) lo = m; else hi = m - 1;
        }
        // From `lo`, row by row, into the next pieces while the rows stay at or below the height.
        Bytes rows;
        std::vector<size_t> starts;   // where each piece's rows begin in `rows`
        size_t p = 0;
        for (uint32_t k = lo; k < end; ++k) {
            auto piece = b.Get(k);
            if (piece.IsErr()) return Error{piece.GetError()};
            starts.push_back(rows.size());
            rows.insert(rows.end(), piece.Value()->body.begin(), piece.Value()->body.end());
            bool past = false;
            for (;;) {
                const size_t p0 = p;
                const size_t e = ItemEnd(rows.data(), rows.size(), p);
                if (e == SIZE_MAX) return Bad("the rows of piece " + std::to_string(k) + " are not CBOR");
                if (e == 0) break;   // the row goes on in the next piece
                json r;
                try { r = json::from_cbor(rows.begin() + static_cast<long>(p), rows.begin() + static_cast<long>(e)); }
                catch (const std::exception&) { return Bad("a row of piece " + std::to_string(k) + " does not decode"); }
                p = e;
                if (Bin(r, "TransactionHash") == tx_hash) {
                    // The proof starts at the piece that holds the row's first byte when that piece begins a row, else at
                    // the nearest one before it that does (a verifier reads the rows from the proof's first byte).
                    const size_t row_at = p0;
                    uint32_t q = lo;
                    for (uint32_t s = lo; s <= k; ++s) if (starts[s - lo] <= row_at) q = s;
                    for (; q > lo; --q) {
                        auto begins = b.Begins(q, first, name);
                        if (begins.IsErr()) return Error{begins.GetError()};
                        if (begins.Value()) break;
                    }
                    Proof proof;
                    proof.snapshot = source.snapshot;
                    proof.part = name;
                    for (uint32_t s = q; s <= k; ++s) proof.pieces.push_back(b.Proved(s));
                    if (q > 0) {
                        auto prev = b.Get(q - 1);
                        if (prev.IsErr()) return Error{prev.GetError()};
                        proof.before = b.Proved(q - 1);
                    }
                    return std::optional<Proof>(std::move(proof));
                }
                if (Int(r, "BlockHeight") > static_cast<int64_t>(height)) { past = true; break; }
            }
            if (past) break;
        }
    }
    return std::optional<Proof>();
}

}  // namespace tx_proof
}  // namespace transaction
}  // namespace zoobc
