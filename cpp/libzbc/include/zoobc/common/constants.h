// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#ifndef ZOOBC_COMMON_CONSTANTS_H
#define ZOOBC_COMMON_CONSTANTS_H

#include <cstddef>
#include <cstdint>
#include <array>
#include <vector>
#include <cstring>
#include <algorithm>  // For std::min

#include "zoobc/common/types.h"  // TransactionType, IsNodeFeeExemptType

namespace zoobc {

// 128-bit intermediate for money arithmetic that would overflow int64 on the way to a result that
// fits. Used where a balance is scaled by a share (deposit x price, pool x participation score):
// the operands are each well inside int64 but their product is not, and the alternatives are worse —
// long double silently loses precision on values this large, and the q/r split this codebase uses
// elsewhere still overflows when both factors are large.
//
// __int128 is a GCC/Clang extension rather than ISO C++, so a bare use draws -Wpedantic on every
// line that mentions it. __extension__ is the sanctioned way to say "this is deliberate": it
// silences the diagnostic for the alias without disabling the warning anywhere else, and it changes
// nothing about the code generated.
__extension__ typedef __int128 int128_t;

namespace constants {

// Genesis Account Address (matching Go: common/constant/genesis.go)
// This is the special account used for genesis block transactions
// ZBC_ODR3YPWN_FQBDD6SV_OJ3YO3PK_E5UVSXW3_5DYQ3PTL_AXSJKNQ4_UDLNXYXC
// The genesis account is exempt from certain validations (e.g., balance checks)
constexpr std::array<uint8_t, 36> MAINCHAIN_GENESIS_ACCOUNT_ADDRESS = {
    0, 0, 0, 0,  // Account type prefix (ZBC = 0)
    4, 38, 67, 253, 92, 95, 59, 100, 189, 107, 56, 136,
    47, 119, 39, 253, 197, 214, 238, 227, 195, 84, 243, 171,
    157, 123, 143, 247, 193, 132, 1, 64
};

// Helper function to check if an address is the genesis account
inline bool IsGenesisAccount(const std::vector<uint8_t>& address) {
    if (address.size() != MAINCHAIN_GENESIS_ACCOUNT_ADDRESS.size()) {
        return false;
    }
    return std::memcmp(address.data(), MAINCHAIN_GENESIS_ACCOUNT_ADDRESS.data(),
                       MAINCHAIN_GENESIS_ACCOUNT_ADDRESS.size()) == 0;
}

// Cryptography constants
constexpr size_t PUBLIC_KEY_SIZE  = 32;
constexpr size_t PRIVATE_KEY_SIZE = 64;
constexpr size_t SIGNATURE_SIZE   = 64;
constexpr size_t HASH_SIZE        = 32;

// ZBC Unit (matching Go's OneZBC = 100000000)
constexpr int64_t ONE_ZBC = 100000000LL;  // 10^8 - smallest unit

// Participation Score constants (matching genesis-builder.cpp values)
// These must match the values in genesis-builder.cpp to avoid score/penalty mismatch!
// CRITICAL: If MAX_PARTICIPATION_SCORE is too high, penalties will instantly expel nodes.
constexpr int64_t SCALAR_RECEIPT_SCORE = 1;  // Simplified - no need for ONE_ZBC scaling
// MaxParticipationScore = 10 trillion (matches genesis-builder.cpp)
constexpr int64_t MAX_PARTICIPATION_SCORE     = 10000000000000LL;  // 10^13 = 10 trillion
constexpr int64_t DEFAULT_PARTICIPATION_SCORE = 2000000000000LL;   // 2 trillion (20% of max)
constexpr int64_t MIN_PARTICIPATION_SCORE     = 0;

// Receipt score constants (matching Go: LinkedReceiptScore = 1, UnlinkedReceiptScore = 1)
constexpr uint32_t LINKED_RECEIPT_SCORE   = 1;
constexpr uint32_t UNLINKED_RECEIPT_SCORE = 1;

// Priority strategy (matching Go's PriorityStrategyMaxPriorityPeers = 5). This is the DEFAULT seed;
// the effective value is genesis-tunable via `max_assigned_peers` and read through the accessors
// below (GetMaxPriorityPeers / ReceiptScorePivot / MaxReceiptCount). All PoP receipt/topology/scoring
// math derives from it, so every node must use the identical genesis value (committed to the hash).
constexpr uint32_t PRIORITY_STRATEGY_MAX_PRIORITY_PEERS = 5;
constexpr uint32_t RECEIPT_SCORE_PIVOT = PRIORITY_STRATEGY_MAX_PRIORITY_PEERS - 1;  // legacy default = 4
constexpr uint32_t MAX_RECEIPT_COUNT = PRIORITY_STRATEGY_MAX_PRIORITY_PEERS;        // legacy default = 5

// Genesis-tunable priority-peer count. Set once at startup from the loaded consensus params
// (SetMaxPriorityPeers), exactly like g_network_mode. Defaults to the Go value 5 so behavior is
// unchanged when `max_assigned_peers` is unset.
inline uint32_t g_max_priority_peers = PRIORITY_STRATEGY_MAX_PRIORITY_PEERS;
// Clamp to a floor of 2: the participation-score formula divides by MaxReceiptCount()/2, so a value
// of 1 would divide by zero. 2 is the smallest meaningful priority-peer set anyway.
inline void SetMaxPriorityPeers(uint32_t n) { g_max_priority_peers = (n >= 2) ? n : 2; }
inline uint32_t GetMaxPriorityPeers() { return g_max_priority_peers; }
inline uint32_t ReceiptScorePivot() { return g_max_priority_peers - 1; }  // = MaxPriorityPeers - 1
inline uint32_t MaxReceiptCount()   { return g_max_priority_peers; }      // = MaxPriorityPeers

// Score update threshold (matching Go's BatchReceiptLookBackHeight = 40)
constexpr uint32_t BATCH_RECEIPT_LOOKBACK_HEIGHT = 40;  // Score updates start at block 40

// Wall-clock seconds in a week. Used to DERIVE the nominal "blocks per week" from the block-time
// interval (blocks_per_week = SECONDS_PER_WEEK / block_time_interval), so score-timing tracks the
// configured block cadence automatically instead of being a second hand-entered number.
constexpr int64_t SECONDS_PER_WEEK = 7 * 24 * 60 * 60;  // 604800

// Time constants (blocks) - Go uses 1440 * 4 * 7 = 40320 blocks per week (assuming 15s blocks)
constexpr uint32_t BLOCKS_PER_PERIOD = 1440 * 4 * 7;    // = 40320 blocks/week (Go: BlocksPerPeriod)
constexpr uint32_t BLOCKS_PER_WEEK   = BLOCKS_PER_PERIOD;
constexpr uint32_t BLOCKS_PER_DAY    = BLOCKS_PER_PERIOD / 7;
constexpr uint32_t BLOCKS_PER_HOUR   = BLOCKS_PER_DAY / 24;
constexpr uint32_t BLOCKS_PER_MINUTE = BLOCKS_PER_HOUR / 60;
// The nominal week in blocks for a block cadence (SECONDS_PER_WEEK / block_time_interval): the one
// derivation the startup loader and the score road's receipt drift both use. 15 s -> 40,320.
constexpr int64_t BlocksPerWeekFor(int64_t block_time_interval) {
    return SECONDS_PER_WEEK / (block_time_interval > 0 ? block_time_interval : 15);
}

// Score dynamics: the score road (LV1; include/zoobc/consensus/score_road.h). A missing node loses
// score_loss_per_unit_bps per unit, own blocks climb score_climb_ratio times slower, a producer whose
// blocks carry too few receipts falls on the scale of the climb (0.7.1; decrease_score_divider is still
// read and checked, but no formula uses it); every number is a genesis parameter (call 3). There is no
// per-skip charge any more.

// Block constants - PoP specification
// DO NOT "FIX" THIS TO 15. Blocks land 15 seconds apart, so this looks wrong and has been changed
// to 15 at least three times — each time breaking the chain. The 15-second spacing comes from
// SMITHING_PERIOD below (the wait before the first blocksmith may publish), NOT from this.
// This is PoP's ΔBt: it feeds participation-score timing and the validator's minimum-interval
// bound, where 10 is correct. Two constants, similar names, different jobs.
constexpr int64_t BLOCK_TIME_INTERVAL = 10;  // PoP: ΔBt = 10 seconds per block
constexpr uint32_t MAX_BLOCK_SIZE     = 2 * 1024 * 1024;  // 2 MB

// Incomplete block queue timeouts (matching Go's TimeOutBlockWaitingTransactions)
constexpr int64_t TIMEOUT_BLOCK_WAITING_TRANSACTIONS = 2 * 60;  // 2 minutes
constexpr int64_t CHECK_TIMEOUT_BLOCK_WAITING_TRANSACTIONS = 30;  // seconds

// Smithing time windows (matching Go implementation exactly)
// These define when each blocksmith can produce their block
// NOTE: These are DEFAULTS - can be overridden in genesis config via consensus_params
constexpr int64_t SMITHING_PERIOD = 15;           // Go: MainChainSmithingPeriod - wait after previous block
constexpr int64_t BLOCK_CREATION_TIME = 30;       // Go: MainSmithingBlockCreationTime - window to create block
constexpr int64_t NETWORK_TOLERANCE = 15;         // Go: MainSmithingNetworkTolerance - propagation tolerance
constexpr int64_t BLOCKSMITH_TIME_GAP = 10;       // Go: MainSmithingBlocksmithTimeGap - gap between turns

// Timing design (from Go blocksmithStrategyMain.go):
// - First blocksmith: starts at previousBlock.Timestamp + SMITHING_PERIOD (15s)
//   Valid window: 15s to 60s (SMITHING_PERIOD to SMITHING_PERIOD + BLOCK_CREATION_TIME + NETWORK_TOLERANCE)
// - Each subsequent blocksmith: starts BLOCKSMITH_TIME_GAP (10s) later
//   Each has a 45s window (BLOCK_CREATION_TIME + NETWORK_TOLERANCE)
// - Windows OVERLAP by 35s (45s window - 10s gap), allowing multiple valid producers
// - Cumulative difficulty favors blocks produced by earlier/higher-priority blocksmiths
constexpr int64_t EMPTY_BLOCK_SKIPPED_LIMIT = 10; // Go: EmptyBlockSkippedBlocksmithLimit

// Transaction constants (matching Go: common/constant/transaction.go)
// What a transaction's message may hold (TransactionValidator's message check, at the height of the block that carries
// it). From rule message_4096_bytes (owner decision D125) every message holds up to MESSAGE_MAX_BYTES whatever it carries:
// text, a message sealed to its recipient (crypto/message_encryption.h: 52 bytes of envelope, so 4,044 bytes of
// plaintext) or another chain's signed transaction (a foreign carrier, held to the same 4,096 bytes on both sides of
// the rule). Below the rule text held MESSAGE_TEXT_MAX_BYTES_BEFORE_4096 and a sealed message that plus
// MESSAGE_SEALED_ALLOWANCE_BEFORE_4096. The minimum fee prices every byte of it (TransactionValidator::CalculateMinimumFee).
constexpr size_t MESSAGE_MAX_BYTES = 4096;
// The longest envelope signature of a classical account: an uncompressed secp256k1 key with its signature (2 + 65 + 64). The
// bytes above it are priced like body bytes (TransactionValidator::CalculateMinimumFee).
constexpr size_t CLASSICAL_SIGNATURE_MAX_BYTES = 131;
constexpr size_t MESSAGE_TEXT_MAX_BYTES_BEFORE_4096 = 256;
constexpr size_t MESSAGE_SEALED_ALLOWANCE_BEFORE_4096 = 64;
constexpr int MAX_MESSAGE_LENGTH_ESCROW_INSTRUCTION = 128000;  // 128kb
// DeclineEscrowRequest (type 516): the decliner's reason (the payer's for a request, the recipient's for an
// escrow), stored with the request or the escrow and returned by the API.
// A short human note ("wrong amount", "already paid"), so a cap well under one block's share of bytes.
constexpr size_t ESCROW_REQUEST_DECLINE_REASON_MAX = 512;
constexpr int MAX_NUMBER_OF_TRANSACTIONS_IN_BLOCK = 500;
constexpr int MIN_TRANSACTION_SIZE_IN_BLOCK = 176;
constexpr int MAX_PAYLOAD_LENGTH_IN_BLOCK = MIN_TRANSACTION_SIZE_IN_BLOCK * MAX_NUMBER_OF_TRANSACTIONS_IN_BLOCK;
constexpr int64_t TRANSACTION_EXPIRATION_OFFSET = 3600;  // 3600 seconds
// 12 F3 (rule tx_expiry_field): a version-3 transaction states its own expiry window in seconds
// (0 = the hour above), capped here; the snapshot's replay floor spans the cap so a fast-synced
// node still refuses every re-broadcast of a still-valid transaction.
constexpr int64_t TRANSACTION_EXPIRY_CAP = 86400;        // one day
// How far ahead of its block (consensus, rule tx_timestamp_bound) or of the node's clock (admission) a
// transaction's timestamp may be. Without a bound a transaction dated years ahead never expires.
constexpr int64_t TRANSACTION_FUTURE_TOLERANCE = 3600;
// TX5 (owner decision, 2026-10-26): the longest a transaction stays valid after the block that first
// carried it: its stated expiry (at most a day after its timestamp) plus the hour its timestamp may lead
// that block. 25 hours: every node keeps transaction ids, the replay guard, at least this long.
constexpr int64_t TRANSACTION_REPLAY_WINDOW_SECONDS = TRANSACTION_EXPIRY_CAP + TRANSACTION_FUTURE_TOLERANCE;
// Rule multisig_release_inner: how long a release transaction inside a MultiSignature may be used after its timestamp
// (MultisignatureService::ReleaseInnerTimeProblem): the time several people have to sign on separate devices.
constexpr int64_t RELEASE_INNER_EXPIRY_SECONDS = 7 * 86400;
constexpr int64_t ONE_FEE_PER_BYTE_TRANSACTION = 10000;  // Used for fee per byte accuracy
constexpr int COMPLETE_MINUTES_UNIT = 60;  // 60 seconds

// Fee constants (matching Go: common/fee/constant.go)
// SendZBCFeeConstant = OneZBC / 100 = 1,000,000
constexpr int64_t SEND_ZBC_FEE_CONSTANT = ONE_ZBC / 100;
// InitialFeeScale = OneZBC / 100 = 1,000,000
constexpr int64_t INITIAL_FEE_SCALE = ONE_ZBC / 100;
constexpr double FEE_PER_CHARACTER_MULTIPLIER = 0.1;  // 1000 char = 1 ZBC with initial fee
constexpr int ESCROW_LIFETIME_DIVIDER = 24;  // 24 hours

// Node registration constants
constexpr int64_t MIN_NODE_REGISTRATION_BALANCE = 100000000;  // 1 ZBC

// Database constants
constexpr int DATABASE_SCHEMA_VERSION = 1;

// Network constants
constexpr uint16_t DEFAULT_P2P_PORT  = 7000;
constexpr uint16_t DEFAULT_API_PORT  = 7001;
constexpr uint32_t MAX_PEER_COUNT    = 100;
constexpr uint32_t MIN_PEER_COUNT    = 4;

// Consensus constants (matching Go: common/constant/blockchainSync.go)
// MinRollbackBlocks = 1440: circa half week for a network generating ~2 blocks/minute
constexpr uint32_t MIN_ROLLBACK_BLOCKS = 1440;  // Go: MinRollbackBlocks
constexpr uint32_t SAFE_BLOCK_GAP = MIN_ROLLBACK_BLOCKS / 2;  // Go: SafeBlockGap = 720

// Confirmation depth: the chain keeps producing at the tip, but the last few
// blocks routinely churn (single-block forks resolve in seconds), so any state
// READ or settlement that surfaces to users/wallets should treat
//   confirmed_height = max(0, tip_height - CONFIRMATION_DEPTH)
// as the source of truth. This excludes the reorg-prone tail, so balances,
// token holdings, liquid vesting and cross-node quorum stop flapping. Block
// PRODUCTION/validation still works at the tip; only reads lag by this much.
// 3 blocks ≈ ~1.5 minutes at ~2 blocks/min — users wait ~2 blocks for finality.
constexpr uint32_t CONFIRMATION_DEPTH = 3;

// ============================================================================
// Network Mode Configuration
// ============================================================================
// Network mode affects various parameters like snapshot chunk size, pruning
// intervals, and timing tolerances. Detected from genesis config "is_test_chain".

enum class NetworkMode : uint8_t {
    Mainnet = 0,
    Testnet = 1
};

// Global network mode (set at startup from genesis config)
// Default to Testnet for safety - mainnet requires explicit configuration
inline NetworkMode g_network_mode = NetworkMode::Testnet;

// Helper to check network mode
inline bool IsTestnet() { return g_network_mode == NetworkMode::Testnet; }
inline bool IsMainnet() { return g_network_mode == NetworkMode::Mainnet; }

// Set network mode from genesis config "is_test_chain" field
inline void SetNetworkMode(bool is_test_chain) {
    g_network_mode = is_test_chain ? NetworkMode::Testnet : NetworkMode::Mainnet;
}

// ============================================================================
// Snapshot Constants (matching Go: common/constant/snapshot.go)
// ============================================================================
// Values differ between testnet and mainnet for practical reasons:
// - Testnet: smaller chunks, more frequent snapshots for faster testing
// - Mainnet: larger chunks, monthly snapshots for production efficiency

// Snapshot chunk size: Testnet=100KB, Mainnet=1MB
constexpr uint32_t SNAPSHOT_CHUNK_SIZE_BYTES_TESTNET = 100 * 1024;   // 100 KB
constexpr uint32_t SNAPSHOT_CHUNK_SIZE_BYTES_MAINNET = 1024 * 1024;  // 1 MB

inline uint32_t GetSnapshotChunkSize() {
    return IsTestnet() ? SNAPSHOT_CHUNK_SIZE_BYTES_TESTNET : SNAPSHOT_CHUNK_SIZE_BYTES_MAINNET;
}

// Snapshot generation timeout: Testnet=10min, Mainnet=30min
constexpr int64_t SNAPSHOT_GENERATION_TIMEOUT_TESTNET = 10 * 60;   // 10 minutes
constexpr int64_t SNAPSHOT_GENERATION_TIMEOUT_MAINNET = 30 * 60;   // 30 minutes

inline int64_t GetSnapshotGenerationTimeout() {
    return IsTestnet() ? SNAPSHOT_GENERATION_TIMEOUT_TESTNET : SNAPSHOT_GENERATION_TIMEOUT_MAINNET;
}

// Snapshot interval in blocks: Testnet=1440 (~12h), Mainnet=172800 (~30 days)
constexpr uint32_t SNAPSHOT_INTERVAL_TESTNET = 1440;        // ~12 hours at 2 blocks/min
constexpr uint32_t SNAPSHOT_INTERVAL_MAINNET = 172800;      // ~30 days at 2 blocks/min

inline uint32_t GetSnapshotInterval() {
    return IsTestnet() ? SNAPSHOT_INTERVAL_TESTNET : SNAPSHOT_INTERVAL_MAINNET;
}

// Legacy constants for backward compatibility (use functions above instead)
constexpr uint32_t SNAPSHOT_CHUNK_SIZE_BYTES = 100 * 1024;  // Deprecated: use GetSnapshotChunkSize()
// Snapshot payload format. 2 (2026-09-23): the payload names its format; account_balance carries
// transact_policy, account_dataset its storage and object columns, app its channel flag; the generic
// StateTables section carries every column of the tables format 1 left out (triggers, oracle, dataset
// objects and ACLs, release governance, stored files, longevity, storage proofs, app settlements,
// escrow requests, the topology cache, bridge coins). A node refuses any other format: format 1 is
// missing state, and a node built from it forks.
// 3 (0.5.8, SP11): a FundedBlocks section carries the header of every block that holds a funded
// transaction, so a node that joins from the snapshot can place each one in its block, as the nodes
// that ran the chain do. Every snapshot the decentralised storage keeps from block 0 of a relaunched
// chain is format 3: a later format must keep reading 3 on the archive's read path.
constexpr uint32_t SNAPSHOT_FORMAT_VERSION = 3;
constexpr int64_t SNAPSHOT_GENERATION_TIMEOUT_SECONDS = 10 * 60;  // Deprecated

// Lifetime of a snapshot manifest (how long peers advertise it as a valid fast-sync
// target). This MUST outlast the gap to the NEXT snapshot, otherwise the latest manifest
// expires before the next snapshot is created, leaving a recurring window in which
// ShouldUseFastSync() finds no valid manifest -> a node that lost its DB falls back to
// linear block-replay and gets stuck on already-pruned block payloads (unrecoverable).
//
// The lifetime is AUTO-DERIVED from the actual cadence so it can never go stale when the
// snapshot interval changes (e.g. monthly vs. every 240 blocks):
//     lifetime = max( configured_override,
//                     SNAPSHOT_MANIFEST_SAFETY_FACTOR * snapshot_interval_blocks * block_time_s,
//                     SNAPSHOT_MANIFEST_MIN_EXPIRATION_SECONDS )
// The SAFETY_FACTOR term is what guarantees no dead zone; the MIN floor is a comfort
// minimum for tiny dev intervals; a config override is honored only if LARGER (the genesis
// validator rejects a smaller explicit override). GetLatestManifest always returns the
// newest manifest, so a long lifetime only ever keeps the latest one usable.
constexpr int64_t SNAPSHOT_MANIFEST_SAFETY_FACTOR = 3;                          // >= 2 keeps continuity
constexpr int64_t SNAPSHOT_MANIFEST_MIN_EXPIRATION_SECONDS = 30LL * 24 * 60 * 60;  // 30-day floor

// ============================================================================
// Data Pruning Constants
// ============================================================================

// PruningChunkedSize = 500: deletes records in chunks to prevent large transactions
constexpr uint32_t PRUNING_CHUNKED_SIZE = 500;  // Go: PruningChunkedSize

// Number of snapshots to keep for rollback safety
// We keep 2 snapshots: current + one previous for rollback
constexpr uint32_t SNAPSHOTS_TO_KEEP = 2;

// Blocksmith selection constants (PoP consensus)
// Only top X nodes in priority list can produce normal blocks
// Nodes beyond this can only produce empty blocks
constexpr uint32_t MAX_PRIORITY_BLOCKSMITHS = 10;  // the rounds whose block may carry transactions (owner's choice: 10)

// Cumulative difficulty calculation
// Difficulty for a block = DIVISOR / (number of blocksmiths that could have produced it)
// Higher difficulty = block produced on time by high-priority blocksmith
// Lower difficulty = block produced late after many missed turns
constexpr int64_t CUMULATIVE_DIFFICULTY_DIVISOR = 1000000;  // 1 million

// Time constants for admission and coinbase
constexpr int64_t ONE_HOUR = 3600;  // seconds
constexpr int64_t ONE_DAY = 24 * ONE_HOUR;
constexpr int64_t ONE_YEAR = 365 * ONE_DAY;  // seconds per year

// ============================================================================
// Blocksmith Selection Constants (PoP Consensus)
// ============================================================================

// Seed prefix for blocksmith RNG selection (matching Go: common/constant/smith.go)
// Used to deterministically select blocksmiths from the node registry
constexpr const char* BLOCKSMITH_SELECTION_SEED_PREFIX = "zbc-blocksmith";
// One prefix per purpose (10 F5): every consumer of a block seed hashes it under its own tag, so no
// two consensus samples share a stream. The receipt datum sampler reused "zbc-blocksmith" with a
// different generator (domain separation by accident); under rule receipt_datum_prefix it is this.
// The receipt-peer draw uses "zbc-receipt", the topology scramble "zbc-topology-v2", the coinbase
// lottery COINBASE_SELECTION_SEED_PREFIX below, the apps APPS_SEED_PREFIX under rule apps_seed_prefix
// (10 F1-5; before it the apps hashed SHA3(seed || app id) with no prefix).
constexpr const char* RECEIPT_DATUM_SEED_PREFIX = "zbc-receipt-datum";
constexpr const char* APPS_SEED_PREFIX = "zbc-apps";

// 16 F2-3: the readiness gate's window (ROLLING-UPGRADE.md §7.3): a bundle switches on at the first
// height where two thirds of the registered producers signalled it inside the last W blocks.
constexpr uint32_t SIGNAL_WINDOW_BLOCKS = 720;   // three hours at 15 s
// Rule readiness_registry_schedule (owner decision 2026-11-05): the window grows with the registry (CF10, max(720, 5R))
// but never beyond the blocks every node holds: a pruned node keeps MIN_ROLLBACK_BLOCKS below its tip (BlockService::
// PruneData) and a snapshot carries as many below its height (GoSnapshotService), so a joiner, a pruned node and a
// full node tally the same headers (consensus/readiness_gate.h SignalWindowAt).
constexpr uint32_t SIGNAL_WINDOW_MAX_BLOCKS = MIN_ROLLBACK_BLOCKS;
static_assert(SIGNAL_WINDOW_BLOCKS <= SIGNAL_WINDOW_MAX_BLOCKS, "the signal window's floor must fit the blocks every node holds");
// 16 F2-4: a bundle activates no earlier than the release registry's height for its release plus
// this (ROLLING-UPGRADE.md §7.4): the time the self-updater needs to reach the fleet.
constexpr uint32_t ACTIVATION_FLOOR_BLOCKS = 5760;   // one day at 15 s
// The short floor of the test chains (owner, 2026-11-23): on the devnet and the testnet (TEST_CHAIN_FLOOR_IDS, the chain_id
// of the genesis) a bundle from 605 on switches on no earlier than this many blocks after the earliest unrevoked
// registration of a release that carries it (0.6.6 and every later release: consensus/registry_floor.h). Until such a
// release is registered the day above stands, as every older binary computes it. The mainnet and any other chain: the day.
constexpr uint32_t TEST_CHAIN_ACTIVATION_FLOOR_BLOCKS = 60;   // fifteen minutes at 15 s
constexpr const char* TEST_CHAIN_FLOOR_IDS[] = {"zoobc-dev", "zoobc-test"};
// Rule release_names_its_wait (D183): a RegisterRelease may name the blocks its rules wait after it, at most this many
// (seven days at 15 s); below the chain's floor (the two above) it is raised to it (consensus/registry_floor.h).
constexpr uint32_t RELEASE_WAIT_MAX_BLOCKS = 40320;

// Salt for turn-based randomness derivation
// Tr0 = hash(block_seed || BLOCKSMITH_TURN_SALT)
// Tri = hash(Tri-1) for i > 0
constexpr const char* BLOCKSMITH_TURN_SALT = "saltbcs";
constexpr size_t BLOCKSMITH_TURN_SALT_LENGTH = 7;

// Coinbase constants (matching Go: common/constant/smith.go)
constexpr const char* COINBASE_SELECTION_SEED_PREFIX = "zbc-coinbase";
constexpr int64_t COINBASE_TOTAL_DISTRIBUTION = 33000000LL * ONE_ZBC;  // 33 million ZBC total
constexpr int64_t COINBASE_TIME = 15 * ONE_YEAR;                       // 15 years distribution period
constexpr double COINBASE_SIGMOID_START = 3.0;
constexpr double COINBASE_SIGMOID_END = 6.0;
constexpr int64_t COINBASE_NUMBER_REWARDS_PER_SECOND = 1;              // 1 reward per second elapsed
constexpr int64_t COINBASE_MAX_NUMBER_REWARDS_PER_BLOCK = 600;         // Max rewards per block
// Large-fee smoothing: a big reward pool shouldn't be a jackpot for the few
// time-based lottery winners. Spread it across ~1 extra winner per this much pool
// (bounded by the 600 cap and the active node count). 0 disables. Stateless and
// deterministic — depends only on the pool size + active count, so all nodes agree.
constexpr int64_t COINBASE_SMOOTHING_PER_WINNER = ONE_ZBC;            // ~1 winner per 1 ZBC of pool
// LV4 (owner decision 2026-10-25): a newcomer earns once it has produced a block and maturity_units
// units have passed since its admission (score_road.h, consensus::Mature); no block count here.
// Liveness (owner decisions 2026-10-19; the 0.5.8 score road): the miss limit is the genesis parameter
// liveness_miss_limit (score_road.h). A node is suspended only once this many blocks have passed since its
// last OWN block (call 4: five minutes at 15 s), misses permitting; the miss clock alone scales with N.
constexpr uint32_t LIVENESS_SUSPENSION_FLOOR_BLOCKS = 20;
// Rule equivocation_miss (11 F6 (c) T2): an EquivocationReport's parent block must be within this many
// blocks of the including block (the rollback bound); older evidence is refused.
constexpr uint32_t EQUIVOCATION_EVIDENCE_MAX_AGE_BLOCKS = 720;
// The active-node floor below which nothing is ever expelled (LV1: never below 3 active nodes).
constexpr size_t   LIVENESS_FLOOR_ACTIVE = 3;
// Rule miss_by_rounds (1 F2 (b) + 3 F2): a block that comes more than this many rounds after the
// previous one is a resume after a STALL; it charges no miss and no skip penalty to anyone (the
// network stalled, not a node). Ten rounds is 150 s on the 15 s family, far beyond any single
// node's window and far below the recovery limit (3600 s) that gates the resume block itself.
constexpr int      LIVENESS_STALL_ROUNDS = 10;
// Default of the consensus parameter max_recovery_interval_seconds (rule halt_recovery_param).
constexpr int64_t  MAX_RECOVERY_INTERVAL_SECONDS = 3600;
// Queue attendance (owner decision 2026-10-19, rule queue_attendance): a queued node signs a block no
// older than QUEUE_ATTENDANCE_MAX_AGE_BLOCKS once per QUEUE_ATTENDANCE_WINDOW_BLOCKS; it may miss
// QUEUE_ATTENDANCE_MISSES_ALLOWED windows over its whole wait, the next miss drops it from the queue
// (stake returned); a missed window resets its waiting time. The fee comes out of the stake.
constexpr uint32_t QUEUE_ATTENDANCE_WINDOW_BLOCKS  = 5760;
constexpr uint32_t QUEUE_ATTENDANCE_MAX_AGE_BLOCKS = 120;
constexpr uint32_t QUEUE_ATTENDANCE_MISSES_ALLOWED = 2;   // the floor; rule attendance_any_sign (8 F3) raises it to one admission cycle's windows
// j73: the oldest block a transaction may cite (a ProofOfOwnership's block, an equivocation report's parent, a queue
// attendance's block), counted back from the including block. Block validation refuses a citation of a block the node
// does not hold, so a snapshot carries the block headers this far below its height (GoSnapshotService), or a node
// restored from it refuses blocks the others accept. Each citing rule asserts it stays within this reach.
constexpr uint32_t SNAPSHOT_BLOCK_REFERENCE_REACH = 720;
static_assert(SIGNAL_WINDOW_MAX_BLOCKS <= MIN_ROLLBACK_BLOCKS, "a pruned node must hold the readiness gate's whole window");
static_assert(EQUIVOCATION_EVIDENCE_MAX_AGE_BLOCKS <= SNAPSHOT_BLOCK_REFERENCE_REACH, "the snapshot must carry the blocks an equivocation report may cite");
static_assert(QUEUE_ATTENDANCE_MAX_AGE_BLOCKS <= SNAPSHOT_BLOCK_REFERENCE_REACH, "the snapshot must carry the blocks a queue attendance may cite");
// LV8 (owner decisions 2026-10-25 and 2026-10-27, j52; consensus/node_exit.h): a voluntary exit returns the
// lock after a cool-down, not at once. A registered seat stays in the registry and the draw for the hold and
// leaves at its end with all of its lock, or less the genesis parameter node_lock_at_risk_bps (score_road.h,
// 10 %, to the longevity pool, NB2) when it missed a turn, was suspended, or was missing at the exit; a
// queued node's held amount sits in lock_release until release_height (LV12). The hold is the genesis
// parameter exit_cooldown_blocks; this is its compiled default.
constexpr uint32_t EXIT_COOLDOWN_BLOCKS = 40320;   // 7 days at 15 s
// Rule admission_small_registry_cap (8 F5 / 19 F4): the admission delay's ceiling while the registry is small: below the
// genesis min_registry_size, and under rule admission_small_by_pace_count below admission_small_registry_nodes counted. A chain at the floor must admit faster, not slower.
constexpr int64_t ADMISSION_SMALL_REGISTRY_MAX_DELAY_SECONDS = 604800;
// Rule claim_two_step (9 F3): blocks between a node-key claim's announcement and its execution, one
// admission cycle on the preset (7 days at 15 s), during which the owner may remove the node.
constexpr uint32_t NODE_CLAIM_DELAY_BLOCKS = 40320;
// The pre-genesis roll call (owner decision 2026-10-27, j51; consensus/roll_call.h): the compiled default of the
// genesis parameter roll_call_blocks, the blocks 1 .. N in which a genesis seat's RollCall counts (about five minutes
// at 15 s), and its smallest value (block 1 is drawn over every seat, so a window needs a block after it).
constexpr uint32_t ROLL_CALL_BLOCKS_DEFAULT = 20;
constexpr uint32_t ROLL_CALL_BLOCKS_MIN = 2;
// Rule liveness_attestation (4 F1 / 6 F2 / 9 F2): an ACTIVE node sends the same transaction as a
// proof of life, fee-free (D14), at most once per LIVENESS_ATTESTATION_WINDOW_BLOCKS; the windows
// live in queue_attendance under their own key space (base + ref_height / 120) so they never collide
// with the queue's 5,760-block windows.
constexpr uint32_t LIVENESS_ATTESTATION_WINDOW_BLOCKS = 120;
constexpr uint32_t LIVENESS_ATTESTATION_WINDOW_BASE   = 1u << 30;
// Market creation deposit (forum #398, owner decision 2026-10-19, rule market_deposit_refund): the 50 ZBC is
// held and returned to the creator at the fill that brings the market to this many trades.
constexpr int64_t  MARKET_DEPOSIT_REFUND_FILLS = 100;
// 18 F3 (rule permanent_state_priced): an order's quote notional (amount x price / 1e8) must be at least this
// many units of the quote token, 0.025 (the base action fee's figure), so a fill is worth at least a fee.
constexpr int64_t  ORDER_MIN_NOTIONAL_UNITS = ONE_ZBC / 40;
// Rule order_fills_bounded: one order examines at most this many resting orders when it is matched.
constexpr int64_t  ORDER_MAX_FILLS_PER_ORDER = 100;
// Rule exchange_stop_orders: one account holds at most this many sleeping stop orders in one market (counted as of the
// block a new one lands in), and at most this many stop orders fire in one block; one the limit leaves stays asleep and
// fires in a later block whose transactions trade at or beyond its trigger again.
constexpr int64_t  STOP_ORDERS_PER_ACCOUNT_MARKET = 20;
constexpr int64_t  STOP_ORDERS_FIRED_PER_BLOCK = 50;
// Rule claimable_voucher (transaction/voucher.h): a voucher holds at least VOUCHER_MIN_AMOUNT (0.1 ZBC: on mainnet figures
// a newcomer can send three transfers or keep the account most of a year), and one CreateVoucher makes 1 to
// VOUCHER_MAX_PER_TX (no limit per account or in total; a claim redeems one). Its rent is priced on VOUCHER_RECORD_BYTES, the
// record a voucher keeps in the state while it waits, for its whole life. Its claim allowance is
// VOUCHER_CLAIM_ALLOWANCE_MULTIPLE times a claim's minimum fee at the creating block.
// Its life (owner, 2026-11-17: "30 days unless someone pays for longevity"): VOUCHER_ORDINARY_LIFETIME_BLOCKS (30 days of
// 15-second blocks) is the life a wallet offers; a creator may state any life up to VOUCHER_MAX_LIFETIME_BLOCKS (a year) and
// pays the record's rent for all of it at creation, to the longevity pool. A year bounds how stale the allowance fixed at
// creation may grow against the voted fee scale, and how long a paper bearer note keeps its creator's money held.
constexpr int64_t  VOUCHER_MIN_AMOUNT = ONE_ZBC / 10;
constexpr uint32_t VOUCHER_ORDINARY_LIFETIME_BLOCKS = 172800;
constexpr uint32_t VOUCHER_MAX_LIFETIME_BLOCKS = 2102400;
constexpr size_t   VOUCHER_MAX_PER_TX = 100;
constexpr uint64_t VOUCHER_RECORD_BYTES = 128;
constexpr int64_t  VOUCHER_CLAIM_ALLOWANCE_MULTIPLE = 2;
// Rule reply_allowance (owner decisions D125, D202; transaction/reply_allowance.h): an OfferReplyAllowance pays for at most
// ALLOWANCE_MAX_REPLIES replies (the offer states how many, 1 or more), lives ALLOWANCE_MIN_LIFETIME_BLOCKS (its offer's block
// and the next: a reply goes in a later block than its offer) to ALLOWANCE_MAX_LIFETIME_BLOCKS (30 days of
// 15-second blocks) and pays the rent of an ALLOWANCE_RECORD_BYTES record for its whole life, as a voucher does. No minimum
// amount: the fee of each reply prices it, and an allowance that cannot pay one goes back whole at its end.
constexpr uint32_t ALLOWANCE_MAX_REPLIES = 100;
constexpr uint32_t ALLOWANCE_MIN_LIFETIME_BLOCKS = 2;
constexpr uint32_t ALLOWANCE_MAX_LIFETIME_BLOCKS = 172800;
constexpr uint64_t ALLOWANCE_RECORD_BYTES = 128;

// PoP Consensus - Network Topology
// Network topology is reshuffled every ΔΥh blocks to ensure fairness
constexpr uint32_t TOPOLOGY_PERIOD_BLOCKS = 240;  // PoP: ΔΥh = 240 blocks (~1 hour at 15s/block)

// PoP Consensus - Receipt System
constexpr uint32_t RECEIPT_BATCH_SIZE = 100;           // Receipts per batch for Merkle tree
constexpr uint32_t RECEIPT_MERKLE_TREE_DEPTH = 10;     // Merkle tree depth (supports up to 1024 receipts)

// PoP Consensus - Node Admission Queue (matching Go implementation)
// Time-based admission: one node admitted per cycle
// Cycle interval = BaseDelay / numActiveNodes (bounded by min/max)

// Node admission timing (matching Go's node.go constants)
constexpr uint32_t MAX_NODE_ADMITTANCE_PER_CYCLE = 1;  // Go: MaxNodeAdmittancePerCycle = 1
constexpr int64_t NODE_ADMISSION_GENESIS_DELAY = 0;   // Go: NodeAdmissionGenesisDelay = 0
constexpr int64_t NODE_ADMISSION_BASE_DELAY = ONE_HOUR;  // Go: NodeAdmissionBaseDelay = 1 hour
constexpr int64_t NODE_ADMISSION_MIN_DELAY = 60;      // Go: NodeAdmissionMinDelay = 60 seconds
constexpr int64_t NODE_ADMISSION_MAX_DELAY = 72 * ONE_HOUR;  // Go: NodeAdmissionMaxDelay = 72 hours


// Legacy admission rate constants (deprecated - use time-based admission instead)
constexpr uint32_t BASE_ADMISSION_RATE = 1;
constexpr uint32_t MAX_ADMISSION_RATE = 10;
constexpr uint32_t MAX_RATE_THRESHOLD = 1000;
constexpr uint32_t MIN_REGISTRY_SIZE = 10;

// ============================================================================
// AccountDataset Storage Billing Constants
// ============================================================================

// Monthly billing period in blocks (assuming ~15s per block, ~4 blocks/minute)
// 4 blocks/min * 60 min/hour * 24 hours/day * 30 days = 172,800 blocks/month
constexpr uint32_t DATASET_BILLING_PERIOD_BLOCKS = 4 * 60 * 24 * 30;  // ~30 days

// Storage fee rate: cost per byte per billing period (in atomic units)
// Base rate: 1 ZBC per 1 MB per month = 100,000,000 / 1,048,576 ≈ 95 per byte
// This makes storing 1 KB cost ~0.001 ZBC/month
constexpr int64_t DATASET_STORAGE_FEE_PER_BYTE = ONE_ZBC / (1024 * 1024);  // ~95 per byte per month

// Minimum prepaid balance required to setup a dataset (covers ~1 month of 1KB storage)
constexpr int64_t DATASET_MIN_PREPAID_BALANCE = ONE_ZBC / 100;  // 0.01 ZBC

// Grace period blocks before account datasets are disabled for non-payment
// ~7 days grace period
constexpr uint32_t DATASET_BILLING_GRACE_PERIOD_BLOCKS = 4 * 60 * 24 * 7;

// Event type for dataset billing ledger entries
constexpr int32_t EVENT_TYPE_DATASET_STORAGE_FEE = 17;  // New event type for storage fees
constexpr int32_t EVENT_TYPE_DATASET_PRUNED = 18;       // Dataset pruned: owner could not pay storage rent
constexpr int32_t EVENT_TYPE_DATASET_RENT_REWARD = 19;  // Collected rent credited to the longevity pool (14 F6, D11); also a node's storage-proof reward
constexpr int32_t EVENT_TYPE_RENT_TO_POOL = EVENT_TYPE_DATASET_RENT_REWARD;   // the same event, named for where it goes now (dataset and account rent)
constexpr int32_t EVENT_TYPE_DATASET_DEPOSIT_REFUND = 32; // unused ZBS_ deposit returned to owner on prune/delete
constexpr int32_t EVENT_TYPE_DATASET_TRANSFERRED = 33;    // dataset object ownership transfer accepted
// (20, 21 reserved for token survival-financing events on epsilon-survival-financing)
constexpr int32_t EVENT_TYPE_FEE_REFUND = 22;          // Honest-fee: excess over the floor returned to sender
constexpr int32_t EVENT_TYPE_TRIGGER_FIRED = 23;       // Event trigger fired: scheduled amount released to recipient

// ---- Token survival financing (longevity) — TOKEN_DESIGN.md §8a ----------
// A token's registry costs storage rent over time. Each token op's FEE buys
// persistence: funded_blocks = fee * billing_period / period_cost, added to the
// token's persist_height. In use → auto-finances (the fee they already pay).
// Unused → persist_height passes the tip → the token is pruned and its unused
// ZBC backing is returned to the creator. Legacy tokens (persist_height==0) are
// never pruned. period_cost is the consensus param `token_persist_period_cost`
// (atomic ZBC to keep one token alive for one billing period); default 1 ZBC/mo.
constexpr int64_t TOKEN_PERSIST_PERIOD_COST = ONE_ZBC;          // 1 ZBC ≈ 30 days of life
constexpr uint32_t MIN_TOKEN_PERSIST_BLOCKS = 4 * 60 * 24;      // floor at issue: ~1 day (below uniform_fee_refund only)
// From `uniform_fee_refund`: the free period every newly issued token gets before any survival
// payment is due. Owner decision 2026-09-23: the free period is ONE rent period for everything, so
// a token lives exactly as long free as a new account does before its first rent. Consensus
// parameter `token_free_persist_blocks`, set in genesis; when a chain does not set it, the node uses
// the chain's `account_rent_period_blocks`, and this constant (one 30-day period of 15-second blocks)
// only when neither is set. An explicit survival payment at issue buys blocks on top of it.
constexpr uint32_t TOKEN_FREE_PERSIST_BLOCKS = DATASET_BILLING_PERIOD_BLOCKS;   // 172,800 blocks = one rent period
constexpr int32_t EVENT_TYPE_TOKEN_EXPIRED = 20;               // token pruned: persistence financing ran out
constexpr int32_t EVENT_TYPE_TOKEN_BACKING_RETURNED = 21;      // expired token's backing paid out: to each holder pro rata (rule token_expiry_to_holders), to the creator below it

// ---- Account survival financing (longevity) — same period/rate as tokens --------
// An ETH-style / regular account costs storage rent over time (it carries a balance
// and a persistent nonce). Every billing period the account pays ACCOUNT_RENT_PERIOD_COST
// out of its balance; while it can pay it persists, when it cannot it is pruned (the row
// + nonce are tombstoned, then reclaimed by snapshot pruning). A re-funded address starts
// fresh at nonce 0. Same period + rate as the token longevity model (owner decision).
constexpr uint32_t ACCOUNT_RENT_PERIOD_BLOCKS = DATASET_BILLING_PERIOD_BLOCKS;  // ~30 days
// Bound the per-block account-rent sweep so a spam wave (a million dust accounts all maturing in the
// same block) can't produce a monster block. Overflow rolls to the next block (oldest-due first).
constexpr uint32_t ACCOUNT_RENT_MAX_PER_BLOCK = 2000;
constexpr int64_t ACCOUNT_RENT_PERIOD_COST = TOKEN_PERSIST_PERIOD_COST;        // 1 ZBC / period
constexpr int32_t EVENT_TYPE_ACCOUNT_RENT_PAID = 24;          // account paid a period of storage rent
constexpr int32_t EVENT_TYPE_ACCOUNT_PRUNED = 25;            // account pruned: could not pay rent / abandoned

// ---- Gateway-oracle (event triggers Phase C) — EVENT_TRIGGERS.md ----------------
// External facts (bridge confirmations, prices) are attested on-chain by the per-block
// authorized blocksmith set (the deterministic priority blocksmiths). The top
// ORACLE_ATTESTER_SET nodes of that turn may attest; an event resolves once
// ORACLE_QUORUM of them agree on the same value (owner decision: 3-of-5 majority).
// Resolution runs in block context (deterministic); a resolved event fires the triggers
// conditioned on it. If <quorum attest this turn, it carries to the next turn's set.
constexpr uint32_t ORACLE_ATTESTER_SET = 5;                  // attesters = top 5 priority blocksmiths
constexpr uint32_t ORACLE_QUORUM = 3;                        // 3-of-5 majority resolves an event
constexpr int32_t EVENT_TYPE_ORACLE_RESOLVED = 26;          // an external event reached quorum + resolved

// ----- Bridge inbound (Plane A: foreign deposit -> mint wrapper coin) -----
// A deposit attestation is an AttestEvent whose event_id starts with this reserved prefix.
// event_id = "ZBRDEP1:<chain>:<ext_txid>:<log_index>"  (uniquely the foreign deposit)
// value    = "<token_id>:<amount>:<recipient_account_hex>"  (the AGREED mint parameters)
// Unlike the gateway-oracle (top-5 blocksmiths), a deposit is authorized by a SUPERMAJORITY
// of the FULL ACTIVE REGISTRY, so forging a mint needs to corrupt that fraction of stake-locked
// nodes. Quorum = ceil(active_size * BRIDGE_QUORUM_NUM / BRIDGE_QUORUM_DEN). Default 2/3.
// oracle_result (keyed by event_id) is the one-shot replay guard: a deposit mints exactly once.
constexpr char     BRIDGE_DEPOSIT_PREFIX[] = "ZBRDEP1:";
constexpr uint32_t BRIDGE_QUORUM_NUM = 2;                    // supermajority numerator   (2/3)
constexpr uint32_t BRIDGE_QUORUM_DEN = 3;                    // supermajority denominator
constexpr int32_t  EVENT_TYPE_BRIDGE_MINT = 27;             // wrapper coin minted on a resolved deposit
// Longest event_id that may ride the FEE-EXEMPT deposit path. A real deposit id is
// "ZBRDEP1:<chain>:<ext_txid>:<log_index>" — a 64-hex txid plus a short chain name, comfortably
// under this. The cap is what keeps the exemption from becoming free unbounded storage: see
// IsFeeExemptBridgeAttestation below.
constexpr uint32_t BRIDGE_DEPOSIT_EVENT_ID_MAX = 200;

// ----- Bridge OUTBOUND (Plane B: burn wrapper coin -> release the foreign asset) -----
// The mirror image of a deposit, and deliberately the same machinery.
//
// A user withdraws by sending the wrapper token INTO custody with a `ZBW1|<dest>` memo. That
// transfer is the WITHDRAWAL TRIGGER: it is on-chain, the user paid for it, and its hash names the
// request. Each registry node then attests
//     event_id = "ZBWDR1:<trigger_tx_hash_hex>"
//     value    = "<token_id>:<amount>:<dest>|<foreign_signature_hex>"
// and at a 2/3 supermajority the chain burns the wrapper from custody.
//
// Two things make the value's split at '|' necessary. Everything BEFORE the '|' is the AGREED
// payload and must match byte-for-byte across nodes — that is what quorum is counted on. Everything
// AFTER is that node's own foreign-chain (EIP-712) signature, which is necessarily DIFFERENT per
// node; if it were part of the agreed payload no two nodes would ever tally together. Publishing it
// here is the point: the chain becomes the collection bus, so ONE submitter can read a whole quorum
// of signatures off-chain state and make a single BridgeCustody.withdraw call. Before this they
// were written to each keeper's local state file, where nothing could ever gather them.
//
// Why this replaced a multisig co-sign: the old path submitted a MultiSignature wrapper from the
// node's own key. MultiSignature REQUIRES a positive fee (and must — it carries an arbitrary inner
// transaction), but the node account holds no balance, so every co-sign was rejected. Funding node
// accounts would have made quorum depend on operators remembering to top up — a liveness failure
// waiting to happen, and it puts spendable funds behind a key stored in plaintext in node.conf.
// How long a bridge event stays live for resolution, counted in blocks since its MOST RECENT
// attestation. Past this, the resolver stops retrying it and it costs nothing per block.
//
// Why an idle window is needed at all: GetUnresolvedEventIds returns every event that has
// attestations and no result, so an event that can NEVER resolve — a forged withdrawal naming a
// trigger that does not exist — was retried on every node at every block, forever, each retry
// costing an attestation query plus a trigger lookup. Attestations are fee-exempt, so a registry
// member could plant those for free and add permanent per-block work to the whole network.
//
// Anchored to the LAST attestation, deliberately, not the first. Anchoring to the first would make
// expiry PERMANENT: re-attesting cannot lower a minimum, so a legitimate withdrawal that missed
// quorum would be dead forever with the user's wrapper stranded in custody. Anchored to the last,
// any keeper can revive a stalled event by attesting again, and an attacker has to keep paying
// block space to keep a junk event alive instead of planting it once and walking away.
//
// 720 blocks is ~3 hours at 15s. The happy path needs about a minute — keepers poll every 15s
// (bridge.json poll_sec) after 2 confirmations — so this is roughly two orders of magnitude of
// headroom, which is what a node that is restarting or resyncing actually needs. It is sized for
// the failure that matters: expiring a real withdrawal strands real money, whereas an over-long
// window only wastes bounded queries.
//
// NOT applied to governance votes, which share the same tables: those are cast by humans through
// the wallet and can legitimately take days to reach 2/3. Their window would have to be far longer.
constexpr uint32_t BRIDGE_EVENT_IDLE_WINDOW = 720;

constexpr char     BRIDGE_WITHDRAWAL_PREFIX[] = "ZBWDR1:";
constexpr char     BRIDGE_WITHDRAWAL_MEMO[]   = "ZBW1|";   // memo that marks a transfer as a trigger; the destination after
                                                           // it must suit the coin's chain
                                                           // (util::address_text_063::WithdrawalDestinationProblem)
constexpr int32_t  EVENT_TYPE_BRIDGE_BURN = 36;            // wrapper burned on a resolved withdrawal

// ----- Bridge version 2 (rules bridge_v2_events to bridge_release_signatures): the five attestation prefixes, spelled
// as transaction/bridge_v2.h spells them (the one grammar of each id and value). A deposit vote, a Bitcoin
// confirmation, a node's bridge key, a committee change and a release signature. Under rule bridge_v2_events the two
// version-1 prefixes above are refused and these must be canonical.
constexpr char     BRIDGE_V2_DEPOSIT_PREFIX[]      = "ZBRDEP2:";
constexpr char     BRIDGE_V2_CONFIRMATION_PREFIX[] = "ZBRCF2:";
constexpr char     BRIDGE_V2_KEY_PREFIX[]          = "ZBKEY2:";
constexpr char     BRIDGE_V2_COMMITTEE_PREFIX[]    = "ZBCOM2:";
constexpr char     BRIDGE_V2_RELEASE_PREFIX[]      = "ZBREL2:";

// ----- The bridge fee (rule bridge_withdrawal_fee, owner decisions D71, D141, D185; transaction/bridge_fee.h). Nothing
// on a deposit. A withdrawal pays a gas part, a fixed number of the coin's units, and a part of its amount; both are
// prices the registry votes (consensus/param_governance.h), and these are their values while a chain has no row.
constexpr int64_t BRIDGE_WITHDRAWAL_FEE_BPS = 20;            // 0.2 % of the withdrawn amount, to the nodes that signed
constexpr int64_t BRIDGE_GAS_PART_NATIVE    = 50000;         // 0.0005 of a foreign chain's own coin (ether)
constexpr int64_t BRIDGE_GAS_PART_TOKEN     = 100000000;     // 1 of a coin that is a token contract (USDC, USDT)

// ---- Scheduler / vested transfers (on-chain scheduler) ----
// Scheduled transfers can be recurring (pull-mode) or vested (push on schedule).
// Events are fired at each scheduled block height or finalization, depending on mode.
constexpr int32_t EVENT_TYPE_VESTING_RELEASE = 28;   // vesting tranche credited to recipient
constexpr int32_t EVENT_TYPE_SCHEDULE_PAID   = 29;   // recurring scheduled payment credited
constexpr int32_t EVENT_TYPE_SCHEDULE_SKIPPED= 30;   // pull-mode fire skipped (owner underfunded)
constexpr int32_t EVENT_TYPE_SCHEDULE_CANCELLED = 34; // schedule cancelled: locked remainder refunded to owner
// Governance: an economic consensus parameter reached a 2/3 registry supermajority and was applied.
constexpr int32_t EVENT_TYPE_CONSENSUS_PARAM_CHANGED = 35;
constexpr int32_t SCHEDULE_MAX_FIRES = 520;          // cap fires/schedule (weekly for ~10y)
constexpr int32_t SCHEDULE_MAX_CONSECUTIVE_SKIPS = 4;// pull-mode auto-cancel threshold
// Upper bound (~100 years) on any ScheduledTransfer time field (cliff_seconds, interval_seconds,
// end_time). These are consensus inputs summed into fire_time arithmetic (current_block_timestamp_
// + cliff_seconds, then += interval_seconds on every re-arm); an unbounded value near INT64_MAX
// would let that arithmetic overflow. Bounding here (on top of the CheckedAddInt64 use at the
// arithmetic sites) keeps both a defense-in-depth belt-and-suspenders and a sane product limit.
constexpr int64_t SCHEDULE_MAX_SECONDS = 100LL * 365 * 24 * 3600;

// ---- On-chain gateway registry (Track B) ------------------------------------
// A gateway registers by locking a stake (refunded when it unregisters) and must prove
// liveness periodically with a GatewayHeartbeat carrying a recent, unforgeable reference
// block hash. A gateway that stops beating is pruned (stake refunded) after a grace window.
// These are the defaults; Task B.4 seeds them into the consensus_parameters table so
// governance can tune them. Until then the code reads these constants directly.
constexpr int64_t GATEWAY_REGISTRATION_COST = 10 * ONE_ZBC;  // 10 ZBC locked at registration
// j87: the compiled values of the two storage prices (the charges, the vote count and the API read these; a chain
// states its own in genesis): the base rate per MiB per billing period, and the oracle multiplier (1.0x).
constexpr int64_t DATASET_STORAGE_COST_PER_MIB = ONE_ZBC;
constexpr int64_t STORAGE_ORACLE_MULTIPLIER_PPM = 1000000;

// Exchange (docs/EXCHANGE_DESIGN.md). Taker fee in basis points, charged on the asset the taker
// RECEIVES, never paid to the block producer (rule taker_fee_to_lottery): in ZBC it joins the block's lottery,
// in a user token its units leave the supply and their share of the backing joins the market's rent deposit;
// makers pay nothing. Seeded into consensus_parameters at
// genesis as `exchange_taker_fee_bps` and governable within 1..100 bps, so this is only the fallback
// when the parameter row is missing (e.g. a chain built before the param existed).
constexpr int64_t EXCHANGE_TAKER_FEE_BPS = 10;               // 0.1%

// Cost to OPEN a trading pair (CreateMarket). Since rule market_deposit_refund (owner decision 2026-10-19)
// it is a DEPOSIT returned at the 100th fill; before the rule it was non-refundable: a market is permanent
// state — there is no close or prune path — so it is a creation fee, not a deposit. Free creation
// would let anyone open a market for every possible pair, forever. Seeded at genesis as
// `market_creation_cost` and governable; this is the fallback when the row is missing.
// NOTE: this is unrelated to the funds an ORDER holds, which are always refunded on cancel/expiry.
constexpr int64_t MARKET_CREATION_COST = 50 * ONE_ZBC;       // 50 ZBC

// Decentralized storage (Phase 6b). Minimum rent deposit to anchor a file manifest. Real
// per-MiB pricing + slashing is Phase 6c; this is a floor so a StoreFile isn't free. Dev value.
constexpr int64_t STORE_FILE_MIN_DEPOSIT = ONE_ZBC / 100;   // 0.01 ZBC (dev; 6c calibrates)
constexpr uint32_t STORE_FILE_MAX_PIECES = 100000;          // bound the manifest size (piece_ids)

// Phase 6c-2 proof-of-storage tally (consensus). Epoch = height / STORAGE_PROOF_EPOCH_BLOCKS; at each
// boundary the PREVIOUS epoch's proofs are tallied. Honest holders earn STORAGE_PROOF_REWARD from the
// storage pool; a holder whose proof disagrees with the quorum loses STORAGE_PROOF_SCORE_PENALTY
// participation score (→ fewer blocks). Dev values; genesis-tunable later.
constexpr uint32_t STORAGE_PROOF_EPOCH_BLOCKS = 240;        // proof/tally cadence (~1h @15s)
constexpr int64_t  STORAGE_PROOF_REWARD = ONE_ZBC / 1000;  // per honest (piece,epoch) proof, from the pool; below rule duty_fee_free only (from it the reward is derived from rent, consensus/duty_economics.h)
constexpr int64_t  STORAGE_PROOF_SCORE_PENALTY = 100000000; // participation-score decrement for a lying holder
constexpr uint32_t GATEWAY_HEARTBEAT_INTERVAL = 5760;        // ~24h at 15s blocks: expected beat cadence.
// A heartbeat answers "is this service still real?", which does not change minute to minute. Beating
// hourly cost a fee every hour per gateway for no extra information, and made a brief restart look
// like a liveness failure. Daily is enough to keep a dead entry from lingering.
// The reference block a heartbeat cites must be within this many blocks of the tip. It MUST
// exceed CONFIRMATION_DEPTH (3) so a heartbeat can cite a fully-confirmed, non-reorg-prone block.
constexpr uint32_t GATEWAY_HEARTBEAT_FRESHNESS_WINDOW = 20;  // > CONFIRMATION_DEPTH
static_assert(GATEWAY_HEARTBEAT_FRESHNESS_WINDOW > CONFIRMATION_DEPTH,
              "heartbeat freshness window must exceed confirmation depth");
constexpr uint32_t GATEWAY_PRUNE_GRACE = 11520;              // ~48h past the last beat before auto-prune.
// Two full missed days before removal: a reboot, a slow resync or a short outage must not cost a
// registry entry, because re-registering costs a stake lock and a round trip.
constexpr int32_t EVENT_TYPE_GATEWAY_PRUNED = 31;           // stale gateway auto-pruned: locked stake refunded to owner

// ---- Paid longevity ------------------------------------------------------------------------
// Rent is charged per period from the target's deposit, at the same per-byte rate the fee floor
// already uses for persistence — one source of truth, so "what it costs to keep a byte alive" is
// one number, not two that can drift apart.
constexpr uint32_t LONGEVITY_BILLING_PERIOD_BLOCKS = 5760;   // ~24h at 15s blocks
constexpr int64_t  LONGEVITY_MIN_DEPOSIT = 10000000;         // 0.1 ZBC — a floor so dust cannot pin a row
// 35 and 36 were already taken by EVENT_TYPE_CONSENSUS_PARAM_CHANGED and EVENT_TYPE_BRIDGE_BURN when
// the longevity events were added, so two different meanings shared one number in the same ledger
// column and no reader could tell them apart. Moved to free numbers rather than left to be decoded by
// guessing which subsystem wrote the row. Safe to renumber: no FundLongevity transaction has ever
// been submitted on either chain, so no ledger row carries the old values. NOTE the column is shared
// with model::EventType (0-16, and 100 for app payouts) — new values belong here, above 36, below 100.
constexpr int32_t EVENT_TYPE_LONGEVITY_FUNDED = 37;          // sponsor paid a deposit to keep a tx alive
constexpr int32_t EVENT_TYPE_LONGEVITY_RENT   = 38;          // rent drawn from a deposit into the pool
constexpr int32_t EVENT_TYPE_LONGEVITY_PAYOUT = 39;          // pool paid out to a node that kept the data
constexpr int32_t EVENT_TYPE_LONGEVITY_REFUND = 40;          // cancelled sponsorship: remainder returned to the sponsor

// Split policy (SetSplitPolicy, type 54 — docs/SPLIT_POLICY.md). A ZBC credit forwarded by the
// receiving account's policy writes one pair of ledger rows per recipient: the account's -share and
// the recipient's +share, so both balances reconcile and a wallet can show "split from X".
constexpr int32_t EVENT_TYPE_SPLIT_OUT = 41;   // the account forwarded a share of an incoming credit
constexpr int32_t EVENT_TYPE_SPLIT_IN  = 42;   // a share of someone's incoming credit landed here
constexpr size_t  SPLIT_POLICY_MAX_RECIPIENTS = 10;

// Uniform fee refund + fee/rent separation (rule `uniform_fee_refund`, docs/FEE_RULES.md).
// The block's distributable pool is total_fee + coinbase - FEE_REFUND + SURVIVAL_PAID
// (Blockchain::DistributablePool). An escrowed transaction's overpay is refunded at creation as an
// ordinary FEE_REFUND (owner decision 2026-09-23). 43 and 44 were the "held with the escrow /
// returned at settlement" pair of an earlier draft of this rule that never ran on any chain; the
// numbers stay reserved so a reader never decodes them as something else. Never written.
constexpr int32_t EVENT_TYPE_ESCROW_FEE_HELD_RESERVED   = 43;
constexpr int32_t EVENT_TYPE_ESCROW_FEE_REFUND_RESERVED = 44;
constexpr int32_t EVENT_TYPE_SURVIVAL_PAID     = 45;  // explicit rent/survival payment into the node pool (negative)
// A fee paid in a token (TransferToken, fee-in-token) that overpaid: the FEE_REFUND row (+excess)
// shows the refund and takes it out of the pool, and this row (-excess) records that the refund
// stays in the TOKEN — those units were never burned — so the sender's ZBC rows still net to zero.
constexpr int32_t EVENT_TYPE_FEE_REFUND_IN_TOKEN = 46;
// A mined transaction that took no ZBC at all from its sender (a free SettleApp no-op, a no-op whose
// sender could no longer cover the fee): the FEE_REFUND row (+fee) takes the declared fee out of the
// reward pool — block.total_fee counts it, nobody paid it — and this row (-fee) records that nothing
// arrived because nothing left, so the sender's rows net to zero. fee_charged reads 0, which is true.
constexpr int32_t EVENT_TYPE_FEE_NOT_COLLECTED = 47;

// Account groups (types 55-58, docs/ACCOUNT_GROUPS.md). A joining address's assets move into the
// group: its ZBC leaves as GROUP_JOIN_OUT on the joining address and arrives as GROUP_JOIN_IN on the
// group account, with the link transaction's id, so both histories reconcile.
constexpr int32_t EVENT_TYPE_GROUP_JOIN_OUT = 48;
constexpr int32_t EVENT_TYPE_GROUP_JOIN_IN  = 49;
// Rule `survival_field` (docs/FEE_RULES.md "Where leftover rent goes"): rent money that reaches the
// longevity node pool other than by the per-period draw. Positive on the pool (0000ZBCLONGV...), and
// negative on a ZBS_ deposit address when its remainder is swept there. Written for: a CloseLongevity
// (the record's remaining deposit), an explicit survival payment (escrow rent, token survival; the
// payer's own row stays EVENT_TYPE_SURVIVAL_PAID), a deleted or pruned dataset's ZBS_ remainder, a
// deleted DFS file's ZBS_ remainder, an exhausted stored file's remainder.
constexpr int32_t EVENT_TYPE_SURVIVAL_TO_POOL = 50;
// FundStoredFile (296): the amount a funder added to a stored file's rent deposit (negative, on the
// funder). The fee is its own row (event 1), as for every type under uniform_fee_refund.
constexpr int32_t EVENT_TYPE_STORED_FILE_FUNDED = 51;
// Ledger completeness (0.5.0, docs/API_REFERENCE.md "Ledger events"). Every ZBC movement writes a row
// naming the transaction (reference id), so a wallet's running balance is sum(balance_change). These
// rows are node-local: account_ledger is not versioned, not in snapshots, and the only consensus
// reader (Blockchain::DistributablePool) sums 22 and 45 alone — none of these is either.
constexpr int32_t EVENT_TYPE_TOKEN_BACKING_LOCKED   = 52;  // IssueToken / MintToken: ZBC backing locked in the token (negative)
constexpr int32_t EVENT_TYPE_TOKEN_REDEEMED         = 53;  // BurnToken: the burned units' backing paid out (positive)
constexpr int32_t EVENT_TYPE_SWAP_OFFER_LOCKED      = 54;  // CreateSwapOffer: the ZBC give side held (negative)
constexpr int32_t EVENT_TYPE_SWAP_OFFER_RELEASED    = 55;  // CancelSwapOffer: the held ZBC give side returned (positive)
constexpr int32_t EVENT_TYPE_EXCHANGE_TRADE         = 56;  // AcceptSwapOffer / PlaceOrder fill: ZBC paid (-) or received (+)
constexpr int32_t EVENT_TYPE_MARKET_CREATION_COST   = 57;  // CreateMarket: the non-refundable creation cost (negative)
constexpr int32_t EVENT_TYPE_ORDER_LOCKED           = 58;  // PlaceOrder: the ZBC hold for the order (negative)
constexpr int32_t EVENT_TYPE_ORDER_RELEASED         = 59;  // unspent ZBC hold returned: at placement, CancelOrder, expiry (positive)
constexpr int32_t EVENT_TYPE_EXCHANGE_TAKER_FEE     = 60;  // PlaceOrder fill: the ZBC taker fee, credited to the lottery carry (rule taker_fee_to_lottery)
constexpr int32_t EVENT_TYPE_TRIGGER_LOCKED         = 61;  // CreateTrigger: the amount locked until it fires (negative)
constexpr int32_t EVENT_TYPE_TRIGGER_CANCELLED      = 62;  // CancelTrigger: the locked amount returned (positive)
constexpr int32_t EVENT_TYPE_SCHEDULE_LOCKED        = 63;  // ScheduledTransfer (pre-locked): per_fire x fires locked (negative)
constexpr int32_t EVENT_TYPE_GATEWAY_STAKE_LOCKED   = 64;  // RegisterGateway: the registration stake locked (negative)
constexpr int32_t EVENT_TYPE_GATEWAY_STAKE_RETURNED = 65;  // UnregisterGateway: the stake returned (positive)
constexpr int32_t EVENT_TYPE_APP_STAKE              = 66;  // CreateApp / JoinApp: a player's stake (negative; a solo bet's + on the apps pool)
constexpr int32_t EVENT_TYPE_APP_RAKE               = 67;  // an app's rake credited to the apps pool (positive)
// 18 F6 (rule apps_payout_cap): a block pays solo wins only up to the pool's inflow of this many blocks (the
// solo stakes bet in the window, per token); a win beyond the remaining cap waits for the next block.
constexpr uint32_t APPS_PAYOUT_INFLOW_WINDOW_BLOCKS = 4 * 60 * 24;   // a day at 15 s
// j49 (owner decision 2026-10-27): a multiplayer app nobody started closes itself this many blocks after its
// creation ("a bit less than a month": 28 days at 15 s, under the 172,800-block snapshot cycle), and each seated
// player gets its stake back less this share, which goes to the longevity pool. Genesis parameters
// (app_open_timeout_blocks, app_unused_share_bps); these are the compiled defaults.
constexpr int64_t APP_OPEN_TIMEOUT_BLOCKS_DEFAULT = 28 * 4 * 60 * 24;   // 161,280
constexpr int64_t APP_UNUSED_SHARE_BPS_DEFAULT    = 1000;                // 10 %
constexpr int32_t EVENT_TYPE_PREPAID_STORAGE_FUNDED = 68;  // AddPrepaidStorage: moved into the prepaid storage balance (negative)
constexpr int32_t EVENT_TYPE_STORED_FILE_RENT       = 69;  // per-period stored-file rent accrued in the storage pool (positive, on the pool)
// docs/FEE_RULES.md "Multisig inner transactions": the fee of a multisig INNER transaction, debited from
// the account that pays it (the multisig account, or its group) as its own row (negative), with the outer
// transaction's id. block.total_fee sums only the outer fees, so Blockchain::DistributablePool adds these
// rows to the reward pool; the inner overpay comes back as an ordinary FEE_REFUND (22), which the pool
// subtracts as usual.
constexpr int32_t EVENT_TYPE_MARKET_DEPOSIT_REFUNDED = 71;  // PlaceOrder fill: the market creation deposit returned to the creator once the market has traded (rule market_deposit_refund)
constexpr int32_t EVENT_TYPE_MULTISIG_INNER_FEE     = 70;
constexpr int32_t EVENT_TYPE_MARKET_RENT_FED        = 72;  // PlaceOrder/CancelOrder: the sender's share of its fee fed into the market's rent deposit (negative) (rule market_rent)
constexpr int32_t EVENT_TYPE_MARKET_PRUNED          = 73;
// 8 F2 display (burn accounting): every ZBC burn wrote one ledger row on the
// burn address (AccountState::BurnAddress, a key nobody holds) with the burned amount as a positive
// change, so supply = genesis + emission - sum(event 74) can be checked from the chain alone. The
// address never has a balance row: the rows are the tally, not a movement into an account. NB2 (ZBC is
// never burned): the lock shares that wrote it go to the longevity pool (event 76); nothing writes it.
constexpr int32_t EVENT_TYPE_BURN                   = 74;
// Owner call 1 (2026-10-26): the lottery carry (AccountState::LotteryCarryAddress). One row per movement
// on the carry: + what a block's lottery could pay to nobody, - what the next block's lottery takes in.
constexpr int32_t EVENT_TYPE_LOTTERY_CARRY          = 75;
// NB2 (owner principle 2026-10-25: ZBC is never burned): the at-risk share of a node's lock lost on an
// expulsion for cause (LV9), an exit while missing (LV8) or a proven double signature (rule
// equivocation_takes_at_risk_share), credited to the longevity pool. One row on the pool, the amount positive,
// transaction_id = the exit's transaction, the expelled node's id or the equivocation report.
constexpr int32_t EVENT_TYPE_LOCK_SHARE_TO_POOL     = 76;
// SP12 (the archive): the storage-epoch reward of the honest holders of the sampled snapshot chunks,
// snapshot_reward_share_ppm of the longevity pool: the pool's side negative, each owner's positive,
// transaction id 0 (BlockService::ProcessSnapshotArchive).
constexpr int32_t EVENT_TYPE_ARCHIVE_REWARD         = 77;
// NB2 / call 18 (ZBC is never burned): a fee a node pays out of its lock instead of its owner's balance (a
// queued node's attendance; the fee of an exit or a claim whose lock is held, netted out of the lock),
// credited to the longevity pool. One row on the pool, the amount positive, transaction_id = the
// transaction that paid it. The payer's own rows say the fee was not collected from its balance (22, 47).
constexpr int32_t EVENT_TYPE_LOCK_FEE_TO_POOL       = 80;
// j48 (owner decision 2026-10-27): a rent the account pays itself (its account rent, its share of a dataset's
// storage rent) comes out of its prepaid storage first, its balance for the rest. The rent row (24, 17) carries the
// whole rent; this row (positive, on the account) carries what the prepaid storage paid, moved out of it toward
// the rent, so the account's rows still sum to its balance's movement (the reverse of 68).
constexpr int32_t EVENT_TYPE_PREPAID_STORAGE_SPENT  = 83;
// j49 (owner decision 2026-10-27): a multiplayer app nobody started closed itself; the share kept from its
// players' stakes (app_unused_share_bps), credited to the longevity pool. One row on the pool, positive,
// transaction_id = the app (its CreateApp). Each player's refund is an app payout (100).
constexpr int32_t EVENT_TYPE_APP_UNUSED_TO_POOL     = 84;
// Rule split_every_credit: a token share a split policy forwards (no ZBC moves: balance_change 0; the units, the token and
// the other side on the row's own columns), on the forwarder (out) and on the recipient (in).
constexpr int32_t EVENT_TYPE_TOKEN_SPLIT_OUT        = 85;
constexpr int32_t EVENT_TYPE_TOKEN_SPLIT_IN         = 86;
// Rule claimable_voucher: what a CreateVoucher holds (each voucher's amount and claim allowance, negative on the creator),
// what a claim pays its receiver (positive, the whole amount; the receiver's split rows follow it), and what comes back to
// the creator (positive: the allowance a claim did not use, or the amount and the allowance at the voucher's end).
// The claim's fee, paid out of the allowance, is the block's like every fee (no row: block.total_fee carries it).
constexpr int32_t EVENT_TYPE_VOUCHER_LOCKED         = 87;
constexpr int32_t EVENT_TYPE_VOUCHER_CLAIMED        = 88;
constexpr int32_t EVENT_TYPE_VOUCHER_RETURNED       = 89;
// Rule reply_allowance: what an OfferReplyAllowance holds (negative on its sender) and what comes back to it (positive: the
// rest when the replies are used up, or at the allowance's end). A reply's fee, paid out of what is left, is the block's
// like every fee (no row: block.total_fee carries it).
constexpr int32_t EVENT_TYPE_ALLOWANCE_LOCKED       = 95;
constexpr int32_t EVENT_TYPE_ALLOWANCE_RETURNED     = 96;
// Rule name_yearly_fee (transaction/name_fee.h): a name's fee for one year (negative on its holder), at the claim with
// the claiming transaction's id and at each anniversary with none; the pool's side is EVENT_TYPE_RENT_TO_POOL.
constexpr int32_t EVENT_TYPE_NAME_FEE               = 97;
// Addresses per group, the controller included. A consensus parameter (`account_group_max_members`);
// this is the default when genesis does not set it (owner decision 2026-09-23: 100). The group pays
// storage rent on its record's weight, which grows with every member (ACCOUNT_GROUP_MEMBER_ENTRY_BYTES
// + the address), so a large group pays for its size.
constexpr int64_t ACCOUNT_GROUP_MAX_MEMBERS_DEFAULT = 100;
// A consent (link or control transfer) names the last height it may be used at; it may not reach
// further than this past the block that carries it (~1 day at 15 s blocks), so a consent cannot sit
// signed and unused for months.
constexpr uint32_t ACCOUNT_GROUP_CONSENT_MAX_BLOCKS = 5760;
// Longest spending period a controller may set on a member: ~1 year at 15 s blocks.
constexpr uint32_t ACCOUNT_GROUP_MAX_PERIOD_BLOCKS = 2102400;
// Group rent is charged on the group record's weight: this fixed part plus, per member, the member
// address length plus ACCOUNT_GROUP_MEMBER_ENTRY_BYTES (permissions, limit, period, spend window).
constexpr uint64_t ACCOUNT_GROUP_RECORD_BASE_BYTES = 96;
constexpr uint64_t ACCOUNT_GROUP_MEMBER_ENTRY_BYTES = 40;
// A link moves every item the joining address owns in one transaction; past this many rows the link
// is refused so one transaction's execution stays bounded.
constexpr size_t ACCOUNT_GROUP_MAX_MOVED_ITEMS = 1000;
// Member permission flags (SetMemberPermissions).
constexpr uint8_t ACCOUNT_GROUP_PERM_SPEND = 0x01;
// A member WITH a spending limit may move the group's tokens (and genesis coins) only when the
// controller also sets this bit (owner decision 2026-09-23). The limit counts ZBC; a token has no
// ZBC price the chain could count, so tokens are all-or-nothing per member. Meaningful only with
// ACCOUNT_GROUP_PERM_SPEND; an unlimited member moves tokens anyway.
constexpr uint8_t ACCOUNT_GROUP_PERM_TOKENS = 0x02;

// StoreFile access control: how many extra addresses may be named on one object.
constexpr size_t  STORE_FILE_MAX_ALLOWED = 16;
constexpr uint32_t SPLIT_POLICY_BP_SCALE = 10000;   // shares are basis points; the sum may be below 10000

}  // namespace constants

// ---- Fee exemption for BRIDGE DEPOSIT attestations ----
//
// A bridge keeper attests from the node's OWN key (00000000 + node_public_key) — which is an
// ordinary ZBC account address, 4-byte type ‖ 32-byte key, and can hold a balance like any other.
//
// It used to hold none "by design", which forced this path to be fee-exempt. That is reversed:
// genesis seeds every registered node's account with an operating balance and the owner tops it up,
// so an attestation pays its own way. An UNFUNDED node simply stops attesting — which is why
// TransactionExecutor logs that case explicitly rather than letting it look like a network fault.
//
// It is NOT exempt by transaction type, unlike those two. AttestEvent also carries the generic
// gateway-oracle traffic, and its event_id is a free-form string up to 4 KB; exempting the whole
// type would let a single registry member write unlimited 4 KB rows into oracle_attestation at zero
// cost. So the exemption is scoped to the one thing that must work without funds: an event_id
// bearing the reserved BRIDGE_DEPOSIT_PREFIX, within BRIDGE_DEPOSIT_EVENT_ID_MAX bytes. Every other
// attestation still pays.
//
// This inspects the body rather than trusting the sender, and it is only half the gate: the
// authoritative "is the sender really a registered node?" check runs in
// TransactionExecutor::CanApplyUnconfirmed, which has the registry. A non-node offering a fee-0
// deposit attestation is bounced there, so this is not a free-transaction hole.
// Both bridge planes ride free: a DEPOSIT attestation (inbound, mints) and a WITHDRAWAL attestation
// (outbound, burns + publishes the foreign signature). Both are one vote per registered node,
// anchored to a fact nobody can invent — a foreign-chain deposit, or the user's own on-chain
// trigger transfer — so neither is a channel for free arbitrary traffic.
// The five version-2 prefixes are bridge attestations too: each is a registered node's duty (a deposit vote, its bridge
// key, a committee member's signature of a change or of a release), so the same registry gate holds them.
inline bool IsBridgeAttestation(TransactionType t, const std::vector<uint8_t>& body) {
    if (t != TransactionType::AttestEvent) return false;
    if (body.size() < 4) return false;
    uint32_t len = 0;
    for (int i = 0; i < 4; ++i)
        len |= static_cast<uint32_t>(static_cast<uint8_t>(body[i])) << (8 * i);
    if (len == 0 || len > constants::BRIDGE_DEPOSIT_EVENT_ID_MAX) return false;
    if (4 + static_cast<size_t>(len) > body.size()) return false;
    const char* const kPrefixes[] = {constants::BRIDGE_DEPOSIT_PREFIX,          constants::BRIDGE_WITHDRAWAL_PREFIX,
                                     constants::BRIDGE_V2_DEPOSIT_PREFIX,       constants::BRIDGE_V2_CONFIRMATION_PREFIX,
                                     constants::BRIDGE_V2_KEY_PREFIX,           constants::BRIDGE_V2_COMMITTEE_PREFIX,
                                     constants::BRIDGE_V2_RELEASE_PREFIX};
    for (const char* p : kPrefixes) {
        const size_t plen = std::strlen(p);
        if (len >= plen && std::memcmp(body.data() + 4, p, plen) == 0) return true;
    }
    return false;
}

// Every transaction a NODE signs and submits for itself. No longer implies a fee exemption (owner
// decision 2026-08-09: the node funds its own account and pays like everybody else) — it identifies
// the traffic whose sender is the node account, so an unfunded node can be reported clearly.
inline bool IsNodeSignedTx(TransactionType t, const std::vector<uint8_t>& body) {
    return IsNodeSignedType(t) || IsBridgeAttestation(t, body);
}

}  // namespace zoobc

#endif  // ZOOBC_COMMON_CONSTANTS_H
