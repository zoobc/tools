// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// The bridge set (bundle 609): the ordered list of the bridge nodes' keys of one epoch, as the custody contract
// BridgeCustodyV3 holds it (root + sum + number), and everything a party computes from it. One copy for the node's
// rules, the API, the keeper and the tests. Pure functions of their arguments: no database, no network, no clock.
//
//   leaf(i)   = keccak256(0x00 ‖ key_i)                 key_i in its 128 contract bytes (X ‖ Y)
//   node      = keccak256(0x01 ‖ left ‖ right)
//   width     = the least power of two not below n; a place past the last key holds 32 zero bytes
//   keys_root = keccak256(0x02 ‖ n as 32 bytes ‖ top)
//   key_sum   = key_0 + key_1 + ... in G1
// The set's order is ascending by the keys' 128 contract bytes, place 0 first: the contract refuses the same keys
// in another order, so the order is part of the rule.
//
// Two files hold the code: bridge_set.cpp needs only Keccak (the tree, the root, the proof for missing places, the
// two digests, the call data); bridge_set_bls.cpp needs the curve (zoobc_bridge/bls.h: the order, the sum, the
// checks of a key, a proof of possession and a part, the added signature of a payout).
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "zoobc/transaction/bridge_v2.h"

namespace zoobc {
namespace transaction {
namespace bridge_set {

using bridge_v2::Address;
using bridge_v2::Bytes;
using bridge_v2::Domain;
using bridge_v2::Hash32;
using bridge_v2::NodeKey;
using bridge_v2::Uint256;
using Key = bridge_v2::SetKey;                    // 48 bytes: a G1 point, compressed (what the chain stores)
using Part = bridge_v2::SetPart;                  // 96 bytes: a G2 point, compressed (a part, a proof, a sum of parts)
using KeyWire = std::array<uint8_t, 128>;         // a key as the contract takes it
using PartWire = std::array<uint8_t, 256>;        // a G2 point as the contract takes it

constexpr uint32_t kMaxKeys = bridge_v2::kMaxSetKeys;
constexpr size_t kMemberBytes = 8 + 48;           // one member in bridge_set.members: node id big-endian ‖ key
// The next node in turn may send a payout after this many blocks: 100 blocks are 25 minutes on the devnet and the
// testnet (a block every 15 seconds, never sooner), longer than Ethereum takes to finalize a payout's block (two to
// three epochs: 12.8 to 19.2 minutes) with about 6 minutes for its inclusion and the reader's and keepers' passes, so
// the next node's view of the contract (read at Ethereum's finalized block) shows the payout of the node before it.
// Not a rule: the chain only lists the turns (the release route's `turn`); the keepers keep them.
constexpr uint32_t kTurnBlocks = 100;

// More than two thirds of n: floor(2n/3) + 1 (4 -> 3, 7 -> 5, 10 -> 7), the contract's own count.
constexpr uint32_t Threshold(uint32_t n) { return bridge_v2::Threshold(n); }

// ---------------------------------------------------------------------------------------------------------------
// The tree (Keccak only). `keys` are in the set's order.
// ---------------------------------------------------------------------------------------------------------------
Hash32 Leaf(const KeyWire& key);
Hash32 TreeNode(const Hash32& left, const Hash32& right);
// Every level, leaves first (padded to the width), the top last (one hash). Empty when there is no key.
std::vector<std::vector<Hash32>> TreeLevels(const std::vector<KeyWire>& keys);
// The top of the tree; 32 zero bytes when there is no key.
Hash32 TreeTop(const std::vector<KeyWire>& keys);
// keccak256(0x02 ‖ count ‖ top): what the contract stores.
Hash32 KeysRoot(uint64_t count, const Hash32& top);
inline Hash32 KeysRootOf(const std::vector<KeyWire>& keys) { return KeysRoot(keys.size(), TreeTop(keys)); }

// The hashes the contract's climb needs to reach the top from the keys at `places` (the nodes that did not sign),
// in the order it takes them. `places` strictly ascending and below the number of keys, else no value. Empty list
// when nobody is missing.
std::optional<std::vector<Hash32>> MissingProof(const std::vector<KeyWire>& keys, const std::vector<uint32_t>& places);
// The contract's climb, written again: the top reached from `leaves` (the leaf hashes of the keys at `places`) with
// `proof`, for a set of `count` keys. No value when the places are not strictly ascending and below `count`, when
// the proof is too short or not used up. A caller compares KeysRoot(count, top) with the set's root.
std::optional<Hash32> Climb(const std::vector<uint32_t>& places, const std::vector<Hash32>& leaves,
                            const std::vector<Hash32>& proof, uint64_t count);

// ---------------------------------------------------------------------------------------------------------------
// The two messages a bridge node signs: the contract's releaseDigest and keySetDigest (EIP-712, version "3", the
// domain's salt = this chain's block-0 hash).
// ---------------------------------------------------------------------------------------------------------------
Hash32 DomainSeparator(const Domain& domain);

struct Release {
    Hash32 id{};                     // bridge_v2::ReleaseId
    Address token{};                 // zero for ether
    Address recipient{};
    Uint256 amount{};                // base units the contract pays the recipient
    Uint256 gas_share{};             // wei that join the contract's gas pool (0 for a token)
};
Hash32 ReleaseStructHash(const Release& release);
Hash32 ReleaseDigest(const Domain& domain, const Release& release);

struct KeySet {
    uint64_t epoch = 0;
    Hash32 keys_root{};
    KeyWire key_sum{};
    uint64_t key_count = 0;
    Address guardian{};
};
Hash32 KeySetStructHash(const KeySet& key_set);
Hash32 KeySetDigest(const Domain& domain, const KeySet& key_set);

// The third message (rule bridge_coin_listed_by_vote, bundle 700): the contract's Token, which lists a coin
// (change 0) or changes a listed coin's figures (the coin's count of changes + 1), and its tokenDigest:
//   Token(address token,uint256 change,uint8 decimals,uint256 dailyCeiling,uint256 dailyShare,uint256 minDeposit,
//         bool depositsOpen,bytes32 custodyAccount,uint256 deadline)
struct Token {
    Address token{};                 // the ERC-20 (zero: ether, a change only)
    uint64_t change = 0;
    uint8_t decimals = 0;            // the token's own
    Uint256 daily_ceiling{};         // base units
    uint64_t daily_share = 0;        // hundredths of a percent of the holdings, 0 to 10,000
    Uint256 min_deposit{};           // base units
    bool deposits_open = true;
    Hash32 custody_account{};        // the coin's ZooBC custody account (its 32 bytes), fixed at the listing
    uint64_t deadline = 0;           // Ethereum's clock, seconds: the last second at which setToken takes the message
};
// The 320 bytes the struct hash is taken of: the typehash, then the nine fields as 32-byte words (deadline last).
Bytes TokenEncoded(const Token& token);
Hash32 TokenStructHash(const Token& token);
Hash32 TokenDigest(const Domain& domain, const Token& token);

// ---------------------------------------------------------------------------------------------------------------
// A payout as the contract takes it: withdraw(Release, signature, Missing).
// ---------------------------------------------------------------------------------------------------------------
struct Payout {
    uint64_t epoch = 0;              // the set the missing places are named against
    uint32_t signers = 0;            // parts in the signature
    uint32_t of = 0;                 // keys in the set
    std::vector<uint32_t> missing;   // places whose part is not in the signature, ascending
    PartWire signature{};            // the G2 sum of the parts
    std::vector<KeyWire> missing_keys;
    std::vector<Hash32> proof;
    bool Enough() const { return of > 0 && signers >= Threshold(of); }
};
// 4-byte selector ‖ the arguments, ready to send to the custody.
Bytes WithdrawCalldata(const Release& release, const Payout& payout);
// A handover as the contract takes it: changeKeySet(next, nextTop, signature, missing, nextSignature, nextMissing).
// `current` is the payout of the set in force over the next set's keySetDigest (its missing places named against
// that set), `incoming` the same digest's payout of the next set (named against the next set); `next_top` is the top
// of the next set's tree (KeysRoot(next.key_count, next_top) is next.keys_root). 4-byte selector ‖ the arguments.
Bytes ChangeKeySetCalldata(const KeySet& next, const Hash32& next_top, const Payout& current, const Payout& incoming);
// A listing or a change of a coin's figures as the contract takes it: setToken(Token, signature, Missing), the payout
// being the set in force's over the token's digest. 4-byte selector ‖ the arguments.
Bytes SetTokenCalldata(const Token& token, const Payout& payout);

// The submitter's turns (a convention of the keepers; the contract needs none): the place that may send first,
// (the first 8 bytes of the release id as a big-endian number) mod n. 0 when n is 0.
uint32_t FirstPlace(const Hash32& release_id, uint32_t n);
// The block from which the member at `place` may send: signed_height + kTurnBlocks x ((place - first) mod n).
uint64_t TurnHeight(uint64_t signed_height, uint32_t first_place, uint32_t place, uint32_t n);
// The block from which anybody may send: signed_height + kTurnBlocks x n.
inline uint64_t OpenToAllHeight(uint64_t signed_height, uint32_t n) {
    return signed_height + static_cast<uint64_t>(kTurnBlocks) * n;
}

// The token id a tool proposes for a bridged coin: the first 8 bytes of SHA3-256("ZBC-BRIDGE-COIN" ‖ block-0 hash ‖
// "ethereum:" ‖ asset), big-endian, the top bit cleared; `asset` is "native" or "0x" + 40 lower-case hex. The chain
// only requires that the id was never used.
int64_t ProposedTokenId(const Hash32& genesis_hash, const std::string& asset);

// ---------------------------------------------------------------------------------------------------------------
// With the curve (bridge_set_bls.cpp).
// ---------------------------------------------------------------------------------------------------------------
struct Member {
    int64_t node_id = 0;
    Key key{};
};

// A whole set, built from its members: the one way root, sum and number are made, by the chain when it forms a
// set and by every node and keeper that checks one.
struct Set {
    uint64_t epoch = 0;
    std::vector<Member> members;     // in the set's order
    std::vector<KeyWire> wire;       // members[i].key as the contract takes it
    Hash32 top{};
    Hash32 keys_root{};
    Key key_sum{};
    KeyWire key_sum_wire{};
    uint32_t Size() const { return static_cast<uint32_t>(members.size()); }
    // The place of a key; no value when it is not in the set.
    std::optional<uint32_t> PlaceOf(const Key& key) const;
    std::optional<uint32_t> PlaceOfNode(int64_t node_id) const;
};
// Orders the members (ascending by the key's 128 contract bytes) and computes the rest. No value when there is no
// member or more than kMaxKeys, when a key is not a good point, when a key or a node id is there twice, or when
// the keys add up to the point at infinity.
std::optional<Set> BuildSet(uint64_t epoch, std::vector<Member> members);
// bridge_set.members: n x (node id, 8 bytes big-endian ‖ key, 48 bytes), in the set's order.
Bytes EncodeMembers(const std::vector<Member>& members);
// No value when the length is not a multiple of 56 bytes or a node id is negative. The order is the bytes' own.
std::optional<std::vector<Member>> DecodeMembers(const Bytes& members);

// A key's whole check: 48 bytes of a point on the curve, in the subgroup, not the point at infinity.
bool GoodKey(const Key& key);
// The key's holder made `proof` for the registry node whose own public key is `node_public_key`.
bool CheckPossession(const Key& key, const NodeKey& node_public_key, const Part& proof);
// `part` is `key`'s part over `digest`.
bool CheckPart(const Key& key, const Hash32& digest, const Part& part);
std::optional<KeyWire> KeyToWire(const Key& key);
std::optional<PartWire> PartToWire(const Part& part);

struct StoredPart {
    Key key{};
    Part part{};
};
// The payout the stored parts allow against `set`: the parts whose key is in the set are added (each at most once,
// by place), every other place is named missing with its key and the shared proof. The parts are taken as checked
// (the chain stores none that fails CheckPart). No value when no part's key is in the set or a part is no point.
// The caller reads Enough() before sending: the contract refuses fewer than Threshold(of) signers.
std::optional<Payout> BuildPayout(const Set& set, const std::vector<StoredPart>& parts);

}  // namespace bridge_set
}  // namespace transaction
}  // namespace zoobc
