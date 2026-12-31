// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// The bridge's version-2 byte strings, digests and keys: one copy for the node's rules (admission, block validity,
// apply, block end), the API, the keeper, the genesis builder and the tests, so that every party that writes or checks
// one of these bytes computes the same thing. Pure functions of their arguments: no database, no network, no clock.
//
// The chain side of the Ethereum bridge:
//   - attestation ids and values (deposit votes, stray returns, and the 0.6.3 committee's bridge keys, committee changes
//     and release signatures, whose spellings rule bridge_v2_events still judges below bundle 609) have exactly one
//     spelling each, so a once-only guard keyed on the id string guards the fact itself;
//   - a release id is keccak(genesis hash || request key): nothing a reorganisation of ZooBC changes, and nothing a
//     second chain can reuse;
//   - more than two thirds, floor(2M/3)+1, the contract's own count (the bridge set's, bridge_set.h).
// The 0.6.3 committee (its proposals, members, signatures and their digests) left in 0.7.0: no chain ever had one.
// Bitcoin: the id and value spellings are recognised so that the rules can refuse a chain that is not declared; no
// Bitcoin digest, derivation or signature check is here.
#include <array>
#include <cstdint>
#include <optional>
#include <string>
#include <vector>

#include "zoobc/common/result.h"

namespace zoobc {
namespace transaction {
namespace bridge_v2 {

using Bytes = std::vector<uint8_t>;
using Hash32 = std::array<uint8_t, 32>;
using Uint256 = std::array<uint8_t, 32>;          // big-endian, as the EVM and EIP-712 encode a uint256
using Address = std::array<uint8_t, 20>;          // an Ethereum address
using NodeKey = std::array<uint8_t, 32>;          // a registry node's key hash, as its registry row names it
using BridgeKey = std::array<uint8_t, 33>;        // a bridge key: compressed secp256k1 public key (02/03 || x)
using PrivateKey = std::array<uint8_t, 32>;       // a secp256k1 private key (the keeper's bridge key file)
using EthSignature = std::array<uint8_t, 65>;     // r || s || v, v = 27 or 28, s <= n/2
using CompactSignature = std::array<uint8_t, 64>; // r || s, s <= n/2 (bridge-key PoP); Ed25519 (node-key PoP)

// ---------------------------------------------------------------------------------------------------------------
// Prefixes, sizes, chains
// ---------------------------------------------------------------------------------------------------------------
constexpr char kDepositPrefix[] = "ZBRDEP2:";
constexpr char kConfirmationPrefix[] = "ZBRCF2:";
constexpr char kKeyPrefix[] = "ZBKEY2:";
constexpr char kCommitteePrefix[] = "ZBCOM2:";
constexpr char kReleasePrefix[] = "ZBREL2:";
constexpr char kDepositPrefixV1[] = "ZBRDEP1:";
constexpr char kWithdrawalPrefixV1[] = "ZBWDR1:";

constexpr size_t kMaxEventIdBytes = 200;      // the AttestEvent limits
constexpr size_t kMaxEventValueBytes = 4096;
constexpr int kAtomicDecimals = 8;            // a ZooBC amount counts 10^-8 of a coin, whatever its decimals
constexpr int kMaxForeignDecimals = 36;       // the contract refuses a token with more
constexpr char kRefusalPrefix[] = "AttestEvent: not the canonical form of a bridge event: ";

enum class Chain : uint8_t { Ethereum = 0, Bitcoin = 1 };
std::string ChainName(Chain chain);                              // "ethereum" | "bitcoin"
std::optional<Chain> ParseChain(const std::string& name);        // exactly those two spellings

// The id begins "ZBRDEP1:" or "ZBWDR1:" (the version-1 events rule bridge_v2_events refuses).
bool IsV1Event(const std::string& event_id);
// The id begins with one of the five version-2 prefixes.
bool IsV2Event(const std::string& event_id);

// ---------------------------------------------------------------------------------------------------------------
// Event ids. `hex` = lower-case [0-9a-f]; `dec` = 0 or [1-9][0-9]*, bounded by its field's type.
//   ZBRDEP2:ethereum:<custody 40 hex>:<nonce dec>
//   ZBRDEP2:ethereum:<custody 40 hex>:t<tx hash 64 hex>:<log index dec>      (a stray ERC-20 transfer)
//   ZBRDEP2:bitcoin:<txid 64 hex, display order>:<vout dec>
//   ZBRCF2:bitcoin:<txid 64 hex>
//   ZBKEY2:<node public key 64 hex>
//   ZBCOM2:<chain>:<new epoch dec>
//   ZBREL2:<chain>:<request key 64 hex>
// ---------------------------------------------------------------------------------------------------------------
enum class EventKind : uint8_t { Deposit = 0, Confirmation = 1, Key = 2, Committee = 3, Release = 4 };

struct EventId {
    EventKind kind = EventKind::Deposit;
    Chain chain = Chain::Ethereum;   // a Key id names no chain: Ethereum here, and meaningless
    // Deposit, ethereum
    Address custody{};
    bool stray = false;              // the `t<tx hash>:<log index>` form
    uint64_t nonce = 0;              // the contract's deposit nonce (not stray)
    uint64_t log_index = 0;          // stray
    // Deposit stray (ethereum): the transaction hash; Deposit and Confirmation (bitcoin): the txid as written
    Hash32 tx_hash{};
    uint32_t vout = 0;               // Deposit, bitcoin
    NodeKey node_public_key{};       // Key
    int64_t epoch = 0;               // Committee: the epoch the change creates
    Hash32 request_key{};            // Release
};
Result<EventId> ParseEventId(const std::string& event_id);

std::string FormatDepositId(const Address& custody, uint64_t nonce);
std::string FormatStrayId(const Address& custody, const Hash32& tx_hash, uint64_t log_index);
std::string FormatKeyId(const NodeKey& node_public_key);

// ---------------------------------------------------------------------------------------------------------------
// Values
//   Deposit, ethereum: m:<token_id dec>:<units dec>:<account hex>   |   r:<token_id dec>:<foreign amount dec>:<sender 40 hex>
//   Deposit, bitcoin:  m:<token_id>:<sats>:<account hex>:<epoch dec> |   r:<token_id>:<sats>:<scriptPubKey hex>:<epoch dec>
//   Confirmation:      c
//   Key:               <bridge public key 66 hex, compressed>:<pop 128 hex = r || s>
//   Committee:         <proposal>|<signature hex>    ethereum 130 hex r||s||v; bitcoin 128 hex r||s
//                      <proposal>|-                   (0.6.3; only the spelling is judged since 0.7.0)
//       proposal = `<guardian 40 hex>;<m1>,<m2>,...` (ethereum) or `-;<m1>,...` (bitcoin), each m = `<node key 64
//       hex>.<bridge key 66 hex>`, 1 to 15 members, strictly ascending (ethereum by address, bitcoin by key bytes)
//   Release, ethereum: <epoch dec>:<signature 130 hex>  (0.6.3; only the spelling is judged since 0.7.0)
//   Release, bitcoin:  <s0>,<s1>,...  one per input, each strict-DER || 01 in hex, or `-`
// `<account hex>` = the 4-byte little-endian account type and its payload: type 0 + 64 hex, type 4 + 40 hex,
// types 5, 6, 7 + 40 hex, type 9 + 64 hex. Which of them a chain may credit is AccountTypeAllowed's (rule R3).
// ---------------------------------------------------------------------------------------------------------------
struct DepositValue {
    char kind = 'm';                 // 'm' mint, 'r' return
    int64_t token_id = 0;
    int64_t units = 0;               // 'm': ZooBC units; bitcoin: satoshis (one satoshi = one unit), either kind
    Uint256 foreign_amount{};        // ethereum 'r': the token's own base units
    Bytes account;                   // 'm': the ZooBC account, typed (4-byte LE type || payload)
    Address sender{};                // ethereum 'r': who sent the stray transfer
    Bytes script;                    // bitcoin 'r': the scriptPubKey to return to
    int64_t epoch = 0;               // bitcoin: the custody epoch the output pays
};
// `id` must be a parsed Deposit id; its chain selects the grammar.
Result<DepositValue> ParseDepositValue(const EventId& id, const std::string& value);
std::string FormatMintValue(int64_t token_id, int64_t units, const Bytes& account);
std::string FormatStrayValue(int64_t token_id, const Uint256& foreign_amount, const Address& sender);

struct KeyValue {
    BridgeKey bridge_public_key{};
    CompactSignature pop{};          // pop_bridge, see PopDigest
};
Result<KeyValue> ParseKeyValue(const std::string& value);
std::string FormatKeyValue(const BridgeKey& bridge_public_key, const CompactSignature& pop);

// The whole spelling check of rule bridge_v2_events for one AttestEvent: empty when `event_id` is not a version-2
// bridge id, or when id and value are canonical; else the refusal, which begins with kRefusalPrefix. Stateless: it
// does not ask whether the chain is declared (rule bridge_declared_only), who sent it (a ZBKEY2 must come from the
// key it names) or anything the state holds.
std::string CanonicalFormProblem(const std::string& event_id, const std::string& value);

// Whether a deposit to an account of `account_type` may be credited on `chain` (ethereum: 0, 4; bitcoin: 0, 5, 6, 7,
// 9). The account type of a typed account is its first four bytes, little-endian.
bool AccountTypeAllowed(Chain chain, int32_t account_type);
int32_t AccountType(const Bytes& account);
// The node's own account (model/node_account.h): the sender its own declaration must have.
Bytes NodeAccount(const NodeKey& node_public_key);

// ---------------------------------------------------------------------------------------------------------------
// Amounts. A ZooBC unit is 10^-8 of a coin. A coin with fd foreign decimals: one unit = 10^(fd-8) base units when
// fd >= 8 (the contract's `unit`; ether: 10^10 wei), else 10^(8-fd) units make one base unit (USDC: 100 units).
// ---------------------------------------------------------------------------------------------------------------
// The smallest ZooBC amount of a coin of `decimals` (10^(8-decimals) units when decimals < 8, else 1); 0 when
// decimals is negative.
int64_t Granule(int64_t decimals);
// The contract's `unit` of a token: 10^(fd-8) when fd >= 8, else 1. Empty when fd is outside 0..kMaxForeignDecimals.
std::optional<Uint256> ForeignUnit(int foreign_decimals);
// units -> base units, exact: units x 10^(fd-8), or units / 10^(8-fd) when that divides. Empty when units < 0, fd is
// outside 0..kMaxForeignDecimals or the division leaves a remainder.
std::optional<Uint256> UnitsToForeign(int64_t units, int foreign_decimals);
// base units -> units, exact: amount / 10^(fd-8) when that divides, or amount x 10^(8-fd). Empty when it does not
// divide, fd is outside the range, or the result exceeds INT64_MAX.
std::optional<int64_t> ForeignToUnits(const Uint256& amount, int foreign_decimals);

// A uint256 from canonical decimal (0 or [1-9][0-9]*, at most 2^256-1); empty for anything else.
std::optional<Uint256> ParseDecimal256(const std::string& text);
std::string FormatDecimal256(const Uint256& value);
Uint256 Uint256FromU64(uint64_t value);
// -1, 0, 1
int CompareUint256(const Uint256& a, const Uint256& b);

// A stray return above the coin's daily ceiling (in base units) is paid in parts: ceil(A / C) of them, C each and the
// rest last, so that every part fits one day of the contract's ceiling. One part (A itself) when A <= C. Empty when A
// is 0, C is 0 or more than `max_parts` parts would be needed.
std::optional<std::vector<Uint256>> SplitReturn(const Uint256& amount, const Uint256& ceiling, uint64_t max_parts);

// ---------------------------------------------------------------------------------------------------------------
// Release id
// ---------------------------------------------------------------------------------------------------------------
// The request key of a stray return: SHA3-256(event id) for `part` 0 (the whole amount, one release), else
// SHA3-256(event id || ":" || part in decimal) for parts 1, 2, ... of a split return. A withdrawal's request key is
// its trigger transaction's hash.
Hash32 ReturnRequestKey(const std::string& event_id, uint64_t part);
// keccak256(genesis || request key): the id the contract pays once.
Hash32 ReleaseId(const Hash32& genesis_hash, const Hash32& request_key);

// The EIP-712 domain of a custody contract (the bridge set's digests, bridge_set.h, take it).
struct Domain {
    uint64_t chain_id = 0;           // EIP-155 chain id
    Address custody{};               // the custody contract
    Hash32 genesis_hash{};           // this ZooBC chain's block-0 hash: the domain's salt
};

// The release's token: 20 zero bytes for asset "native" (any case), else the asset's 20 bytes from "0x" + 40 hex (any
// case). Empty for anything else.
std::optional<Address> TokenAddress(const std::string& asset);
// "0x" + 40 lower-case hex, the spelling of every stored Ethereum address (bridge_chain, bridge_release).
std::string AddressText(const Address& address);
// Exactly "0x" + 40 lower-case hex; empty for anything else.
std::optional<Address> ParseAddressText(const std::string& text);

// ---------------------------------------------------------------------------------------------------------------
// Keys and signatures (secp256k1)
// ---------------------------------------------------------------------------------------------------------------
// A compressed key that names a point on the curve.
bool IsValidBridgeKey(const BridgeKey& key);
// The Ethereum address of a bridge key: keccak256(uncompressed X || Y)[12..32). Empty when not a valid point.
std::optional<Address> EthAddressOfKey(const BridgeKey& key);
// r and s in [1, n), s <= n/2.
bool CanonicalCompactSignature(const CompactSignature& signature);

// Proof of possession, the same bytes in the genesis and on a live chain: preimage = "ZBC-BRIDGE-KEY-V2" (17 bytes) || node key (32) || bridge key (33).
Bytes PopPreimage(const NodeKey& node_public_key, const BridgeKey& bridge_public_key);
// SHA-256(preimage): what the bridge key signs.
Hash32 PopDigest(const NodeKey& node_public_key, const BridgeKey& bridge_public_key);
// pop_bridge: canonical r || s by the bridge key over PopDigest.
bool VerifyPopBridge(const NodeKey& node_public_key, const BridgeKey& bridge_public_key, const CompactSignature& pop);

// The keeper's Ethereum account key (zbc-bridge-keygen), and a bridge key's proof of possession for a node (tests that
// make a ZBKEY2 as it was sent below bundle 609): RFC 6979 deterministic nonces, low s.
std::optional<BridgeKey> BridgePublicKey(const PrivateKey& private_key);
std::optional<CompactSignature> SignPop(const PrivateKey& private_key, const NodeKey& node_public_key);

// ---------------------------------------------------------------------------------------------------------------
// Contract address and threshold
// ---------------------------------------------------------------------------------------------------------------
// The CREATE address: keccak256(rlp([deployer, nonce]))[12..32).
Address CreateAddress(const Address& deployer, uint64_t nonce);
// floor(2M/3) + 1: more than two thirds of M (3->3, 4->3, 5->4, 7->5, 10->7, 11->8, 13->9, 15->11), the contract's own
// formula.
constexpr uint32_t Threshold(uint32_t members) { return (2 * members) / 3 + 1; }

// Lower-case hex of bytes.
std::string Hex(const uint8_t* data, size_t size);
template <size_t N>
std::string Hex(const std::array<uint8_t, N>& bytes) { return Hex(bytes.data(), N); }
inline std::string Hex(const Bytes& bytes) { return Hex(bytes.data(), bytes.size()); }

// ---------------------------------------------------------------------------------------------------------------
// Version 3 (bundle 609): the bridge set. Four more attestations, each with exactly one spelling. They are parsed
// by their own functions, so nothing above changes by a byte below their rules' height.
//   ZBKEY3:<node public key 64 hex>                 value  <key 96 hex>:<proof of possession 192 hex>   declaring
//                                                          -                                            taking it back
//   ZBSET3:ethereum:<epoch dec>                     value  <key 96 hex>:<part 192 hex>
//   ZBREL3:ethereum:<request key 64 hex>            value  <part 192 hex>
//   ZBOPEN3:ethereum:<custody 40 hex>               value  <ethereum chain id dec>:<deploy block dec>:<deploy tx 64 hex>:
//                                                          <deployer 40 hex>:<deployer nonce dec>:<guardian 40 hex>:
//                                                          <min keys dec>:<keys root 64 hex>:<number of keys dec>;<coin>,<coin>,...
//       coin = <token id dec>.<symbol>.<native | asset 40 hex>.<decimals dec>.<foreign decimals dec>.
//              <min deposit dec>.<min withdrawal dec>.<daily ceiling dec>[.<daily share dec>]
//              (the three amounts in ZooBC units; the share, 1 to 10000 hundredths of a percent, only when it is
//              above 0: rule bridge_daily_figure, bundle 700)
//   ZBGRD3:ethereum                                 value  <guardian 40 hex>   (all zeros: no guardian)   bundle 700
// A key is a BLS12-381 G1 point compressed (48 bytes), a part and a proof are G2 points compressed (96 bytes), as
// zoobc_bridge/bls.h takes them. The spelling checks length and lower-case hex only: whether the bytes are a point,
// and whose, is the rule's question (bridge_set.h, the rules of bundle 609).
// ---------------------------------------------------------------------------------------------------------------
constexpr char kDeclarationPrefix[] = "ZBKEY3:";
constexpr char kSetPartPrefix[] = "ZBSET3:";
constexpr char kReleasePartPrefix[] = "ZBREL3:";
constexpr char kOpeningPrefix[] = "ZBOPEN3:";
constexpr char kGuardianPrefix[] = "ZBGRD3:";   // rules bridge_guardian_named, bridge_guardian_voted (bundle 700): the release authority names the guardian; the set's members vote it
constexpr uint32_t kMaxSetKeys = 1000;        // the most keys of a set (one Ethereum transaction can still change it)
constexpr size_t kMaxSymbolBytes = 8;         // an opened coin's symbol: 1 to 8 of A-Z and 0-9
constexpr int64_t kShareWhole = 10000;        // a daily share of 10,000 is the whole (the contract's SHARE_WHOLE)
// The coins' rules of bundle 700 (D218-D224; transaction/bridge_set_state.h and bridge_coin_vote.h say what each does).
constexpr char kAssetNamesRule[] = "bridge_asset_names";
constexpr char kSymbolKeptRule[] = "bridge_coin_symbol_kept";
constexpr char kDailyFigureRule[] = "bridge_daily_figure";
constexpr char kCoinVoteRule[] = "bridge_coin_listed_by_vote";
// Rule bridge_coin_listed_by_vote (transaction/bridge_coin_vote.h): a member's vote of a coin's listing or change.
//   ZBCOIN3:ethereum:<native | asset 40 hex>:<change dec>
//       value  <symbol>.<foreign decimals dec>.<min deposit dec>.<daily ceiling dec>.<daily share dec>.<1|0>:<part 192 hex>
constexpr char kCoinVotePrefix[] = "ZBCOIN3:";

using SetKey = std::array<uint8_t, 48>;       // a bridge node's key
using SetPart = std::array<uint8_t, 96>;      // its part of a signature; a proof of possession has the same form

// The id begins with one of the four version-3 prefixes.
bool IsV3Event(const std::string& event_id);

enum class EventKindV3 : uint8_t { Declaration = 0, SetPart = 1, ReleasePart = 2, Opening = 3, Guardian = 4, Coin = 5 };

struct EventIdV3 {
    EventKindV3 kind = EventKindV3::Declaration;
    Chain chain = Chain::Ethereum;   // always Ethereum in version 3 (a Declaration names no chain)
    NodeKey node_public_key{};       // Declaration
    uint64_t epoch = 0;              // SetPart: the epoch the formed set installs
    Hash32 request_key{};            // ReleasePart
    Address custody{};               // Opening
    bool coin_native = false;        // Coin: ether (written native)
    Address coin_asset{};            // Coin: the token contract; zero for ether
    uint64_t coin_change = 0;        // Coin: 0 a listing, else the coin's count of changes + 1
};
Result<EventIdV3> ParseEventIdV3(const std::string& event_id);

// A coin vote's figures (the value's part before the ':'), amounts in ZooBC units.
struct CoinFigures {
    std::string symbol;              // 1 to kMaxSymbolBytes of A-Z, 0-9
    int foreign_decimals = 0;        // 0..kMaxForeignDecimals
    int64_t min_deposit = 0;         // the smallest deposit, and the smallest withdrawal
    int64_t daily_ceiling = 0;
    int64_t daily_share = 0;         // 0..kShareWhole, always written here
    bool deposits_open = true;
};
struct CoinVoteValue {
    CoinFigures figures;
    SetPart part{};
};
std::string FormatCoinVoteId(bool native, const Address& asset, uint64_t change);
Result<CoinFigures> ParseCoinFigures(const std::string& figures);
std::string FormatCoinFigures(const CoinFigures& figures);
Result<CoinVoteValue> ParseCoinVoteValue(const std::string& value);
std::string FormatCoinVoteValue(const CoinFigures& figures, const SetPart& part);

std::string FormatDeclarationId(const NodeKey& node_public_key);
std::string FormatSetPartId(uint64_t epoch);
std::string FormatReleasePartId(const Hash32& request_key);
std::string FormatOpeningId(const Address& custody);
std::string FormatGuardianId();   // ZBGRD3:ethereum
// A guardian's value: 40 lower-case hex digits; the zero address names no guardian.
Result<Address> ParseGuardianValue(const std::string& value);
std::string FormatGuardianValue(const Address& guardian);

struct DeclarationValue {
    bool take_back = false;          // the value `-`
    SetKey key{};
    SetPart proof{};
};
Result<DeclarationValue> ParseDeclarationValue(const std::string& value);
std::string FormatDeclarationValue(const SetKey& key, const SetPart& proof);
inline std::string FormatTakeBackValue() { return "-"; }

struct SetPartValue {
    SetKey key{};
    SetPart part{};
};
Result<SetPartValue> ParseSetPartValue(const std::string& value);
std::string FormatSetPartValue(const SetKey& key, const SetPart& part);

Result<SetPart> ParseReleasePartValue(const std::string& value);
std::string FormatReleasePartValue(const SetPart& part);

struct OpeningCoin {
    int64_t token_id = 0;            // 1 or more
    std::string symbol;              // 1 to kMaxSymbolBytes of A-Z, 0-9
    bool native = false;             // ether
    Address asset{};                 // the token contract; zero for ether
    int decimals = 0;                // 0..8
    int foreign_decimals = 0;        // 0..kMaxForeignDecimals
    int64_t min_deposit = 0;         // ZooBC units, as bridge_coin holds them
    int64_t min_withdrawal = 0;
    int64_t daily_ceiling = 0;
    // Rule bridge_daily_figure (bundle 700): the coin's daily share of its supply, in hundredths of a percent (0: no
    // share, 10,000: all of it). It has one spelling: a share above 0 follows the ceiling, a share of 0 is not written.
    int64_t daily_share = 0;
};
struct OpeningValue {
    uint64_t chain_id = 0;           // the Ethereum chain id (1 = main network)
    uint64_t deploy_block = 0;
    Hash32 deploy_tx{};
    Address deployer{};
    uint64_t deployer_nonce = 0;
    Address guardian{};
    uint32_t min_keys = 0;           // the contract's floor, at most kMaxSetKeys
    Hash32 keys_root{};              // epoch 0 as the contract was deployed with it
    uint32_t key_count = 0;          // 1..kMaxSetKeys
    std::vector<OpeningCoin> coins;  // at least one
};
// The spelling, and what a value can never mean whatever the chain's state: a smallest number of keys of 0, fewer
// keys than that number, ether written as a token at the zero address (it has one spelling, native), a coin named
// twice (its token id, its symbol, ether, its token contract). What the opening block asks of the value beyond that
// (ether first, the floor, the root being the provisional set's, unused token ids and symbols) is rule
// bridge_opens_by_vote's.
Result<OpeningValue> ParseOpeningValue(const std::string& value);
std::string FormatOpeningValue(const OpeningValue& value);
// The `asset` text of a coin as bridge_coin stores it: "native", or "0x" + 40 lower-case hex.
std::string OpeningCoinAsset(const OpeningCoin& coin);

// A bridge coin's figures, checked: the ONE check the genesis builder applies to a genesis bridge coin and rule
// bridge_opening_figures_checked to each coin of an opening value (and zbc-bridge to each coin of an open file). In this
// order, each problem naming its field:
//   1. ether (native) has 18 foreign decimals;
//   2. decimals = min(8, foreign decimals);
//   3. the smallest withdrawal is at least 1 unit;
//   4. the smallest withdrawal and the daily ceiling are whole granules (Granule(decimals): one base unit of the token);
//   and, only when 3 and 4 hold:
//   5. the daily ceiling is at least the smallest withdrawal;
//   6. the smallest deposit is at most the daily ceiling, and else
//   7. the smallest deposit is the smallest withdrawal.
// Empty when all hold. The genesis builder prints every problem; the opening takes the first.
struct CoinFigureProblem {
    std::string field;   // decimals, foreign_decimals, min_withdrawal, daily_ceiling or min_deposit
    std::string why;     // what follows the field's name
};
std::vector<CoinFigureProblem> CoinFigureProblems(const OpeningCoin& coin);

// The whole spelling check of one version-3 AttestEvent: empty when `event_id` is not a version-3 id or when id
// and value are canonical; else the refusal, which begins with kRefusalPrefix. Stateless, as CanonicalFormProblem.
std::string CanonicalFormProblemV3(const std::string& event_id, const std::string& value);

}  // namespace bridge_v2
}  // namespace transaction
}  // namespace zoobc
