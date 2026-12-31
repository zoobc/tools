// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Shared, STATELESS app-transaction rules — the single source of truth used by BOTH the mempool
// validator (TransactionValidator) and the state executor (TransactionExecutor). Keeping these in one
// place guarantees a bet that the executor would reject is also rejected at mempool admission, so an
// out-of-range wager (e.g. a 12x crash target when the cap is 10x) can never reach a block and cause a
// "Failed to finalize block" / state-divergence error. Nothing here touches chain state.
#include <cstdint>
#include <limits>
#include <string>
#include <vector>

#include "zoobc/common/constants.h"
#include "zoobc/common/result.h"
#include "zoobc/model/transaction.h"

namespace zoobc::database { class Database; }

namespace zoobc {
namespace transaction {
namespace app_rules {

// Deserialize a CreateApp body: app_type(1) token(8) amount(8) seats(1) params_len(2) params, then nothing, a
// channel byte, or the invited opponent as a u32 LE length + its typed account (any kind that can sign) with an
// optional channel byte after it (0.6.0; the opponent was a fixed 36 bytes). Returns false on another shape.
bool ParseCreateAppBody(const std::vector<uint8_t>& b, model::CreateAppTransactionBody& o);

// Registry membership (must match everywhere): 2P 1..8, solo 16..21, party 32..35.
bool AppTypeKnown(int app_type);
// Solo-vs-house range (16..31).
bool IsSoloApp(int app_type);

// Multi-play: every solo house app may be played N times from ONE block seed (params carry a trailing
// [N] byte after the app's "choice" bytes; N absent => 1). Total stake is split evenly across the N
// plays and payouts summed. This is the SINGLE source of truth for the layout, shared by the validator
// and the executor so they can never disagree on N.
constexpr int kAppMaxRepeat = 100;  // per-tx cap on N (single byte, 1..100)
// Number of "choice" bytes a solo app's params carry BEFORE the optional trailing [N] repeat count:
// dice[type,total]=2, coinflip[choice]=1, roulette[type,value]=2, slots[]=0, lottery[pick]=1,
// crash[T_lo,T_hi]=2. Returns 0 for non-solo / unknown types.
int AppBaseParamLen(int app_type);
// The clamped repeat count N encoded in `params` for `app_type`: params[base] if present, else 1;
// clamped to [1, kAppMaxRepeat]. Identical logic in validator and executor.
int AppRepeatCount(int app_type, const std::vector<uint8_t>& params);

// Full stateless validity of a CreateApp body: known type, seats/solo consistency, and per-app
// param bounds (crash target 1.01x..10x, battleship seats=2 + 3200-byte board), plus the shared
// multi-play repeat count N (1..kAppMaxRepeat) with stake divisible so each play gets >=1 unit.
// Does NOT check fee, balances, or the apps-pool cap — those are tx-level / state-dependent.
Result<void> ValidateCreateAppStateless(const model::CreateAppTransactionBody& body);

// Deserialize a AppMove body: app_id(8) move_len(2) move_bytes. Returns false on truncation.
// Shared by the executor (ExecuteAppMove) and the mempool validator so an app-id/turn check at
// admission can never disagree with the executor about what the body says.
bool ParseAppMoveBody(const std::vector<uint8_t>& b, model::AppMoveTransactionBody& o);

// Deserialize a bare app-id body (ResignApp / ClaimAppTimeout): app_id(8). Returns false on
// truncation.
bool ParseAppIdBody(const std::vector<uint8_t>& b, int64_t& id);


// Seats (0.6.0, ADDRESS-TYPES items 5 and 6): model::App.players holds the seats in order, each a u8 length and the
// seat's typed account, so every kind that can sign sits in a seat (a 24-byte Ethereum account
// beside a 36-byte ZooBC one); before, seats were fixed 36-byte slots and four kinds could play. A solo app has one.
std::vector<std::vector<uint8_t>> Seats(const std::vector<uint8_t>& players);
int SeatCount(const std::vector<uint8_t>& players);
std::vector<uint8_t> SeatAt(const std::vector<uint8_t>& players, int i);   // empty when there is no such seat
void AppendSeat(std::vector<uint8_t>& players, const std::vector<uint8_t>& account);
// Whether an account may sit in a seat: a typed account of a kind that can sign
// (TransactionUtil::IsSigningAccountType), at most 255 bytes.
bool SeatKindCanPlay(const std::vector<uint8_t>& account, uint32_t at_height);
// Rule canonical_account_forms (0.6.1): whether a seat's kind signs a state-channel move voucher. A channel app
// (CreateApp channel 1) ends only by SettleApp (AppMove, ResignApp and ClaimAppTimeout are no-ops for it), and a
// voucher's signature is 64 bytes (ParseSettleAppBody): ZooBC, Solana (ed25519), Polkadot (sr25519) and Taproot
// (BIP-340) sign one; Ethereum and Tron (65), the Bitcoin carried-key kinds and Ripple (99 or 131), Cardano and Tezos
// (98) cannot, so such a seat could never sign a move and could only lose by forfeit. Every other app ends by
// on-chain moves, ResignApp, ClaimAppTimeout or the unstarted-app close, which every kind that signs can send.
bool SeatSignsVoucher(const std::vector<uint8_t>& account, uint32_t at_height);
// The refusal for a CreateApp under the rule (creator and invited opponent of a channel app, a full-key opponent),
// empty when it stands. JoinApp asks SeatSignsVoucher of its sender against the app's channel flag.
std::string CreateAppSeatRefusal(const model::CreateAppTransactionBody& body, const std::vector<uint8_t>& creator,
                                 uint32_t at_height);

// Seated-player index of `addr` in `g.players`, or -1 if `addr` is not seated (accounts are typed: one form).
int AppPlayerIndex(const model::App& g, const std::vector<uint8_t>& addr);

// Whether `addr` is the seated player currently on the clock: g.turn is in range AND
// addr == the seat at g.turn. This is the EXACT check ExecuteAppMove enforces
// for both a real move and a keep-alive (empty move_bytes) — the "Not your turn" rejection. The
// mempool validator calls this identically so an off-turn AppMove can never be admitted/selected
// and then fail at execution (which fails the whole block).
bool IsPlayerOnClock(const model::App& g, const std::vector<uint8_t>& addr);

// ---- State-channel move vouchers (Track B) ----
// A move voucher commits the mover's signature to (app_id, seq, prev_state_hash, move). Chaining to
// prev_state_hash makes the ordered voucher list tamper-evident: a move can't be reordered, replayed,
// or grafted onto a different state. Both the wallet (signing) and the SettleApp executor (verifying
// during replay) MUST use this exact digest, so it lives here in the single-source rules module.
// Digest = SHA3-256( app_id(8 LE) ‖ seq(4 LE) ‖ prev_state_hash ‖ move_bytes ).
std::vector<uint8_t> VoucherDigest(int64_t app_id, uint32_t seq,
                                   const std::vector<uint8_t>& prev_state_hash,
                                   const std::vector<uint8_t>& move_bytes);

// Deserialize a SettleApp body: app_id(8 LE) | final_seq(4 LE) | move_count(4 LE) |
//   [ seat(1) | move_len(2 LE) | move_bytes | signature(64) ] * move_count.
// Returns false on truncation or if final_seq != move_count. Shared by the admission validator and
// the executor so they can never disagree about what a settlement carries.
bool ParseSettleAppBody(const std::vector<uint8_t>& b, model::SettleAppTransactionBody& o);

// Verify a move voucher's signature: `signature` must be a valid signature by `player_address`
// (the seat's typed account) over `digest`. Uses the account-type-aware verifier, so a
// ZBC player's ed25519 sig verifies the same way transaction signatures do. Returns false on any error.
bool VerifyVoucher(const std::vector<uint8_t>& player_address,
                   const std::vector<uint8_t>& digest,
                   const std::vector<uint8_t>& signature);

// Rule apps_params_bounded: "" when a CreateApp's params are what its engine reads (a solo bet: its choice bytes and
// the optional repeat byte; Battleship: the 3,200-byte board commitment; every other type: none), the refusal otherwise.
// A dice move carries at most kAppDiceMoveMaxBytes.
std::string ParamsLayoutRefusal(const model::CreateAppTransactionBody& body);
constexpr size_t kAppDiceMoveMaxBytes = 16;
// Rule apps_two_seat_engines: the engines of types 1..8 (tic-tac-toe, chess, connect-four, checkers, reversi, gomoku,
// Battleship, dots-and-boxes) are written for two players.
inline bool IsTwoSeatEngine(int app_type) { return app_type >= 1 && app_type <= 8; }
// Rule dice_apps_no_channel: the party games of types 32..35 roll dice from a block's seed, and a state channel's
// settlement replays the signed moves without one. The refusal for a CreateApp of one with the channel flag, or empty.
inline bool RollsDice(int app_type) { return app_type >= 32 && app_type <= 35; }
std::string DiceChannelRefusal(const model::CreateAppTransactionBody& body, uint32_t at_height);
// The apps whose result the chain draws from its seeds: every solo bet, and the party games of types 32..35, whose moves
// roll dice. (An opening turn is drawn too, but the game's result is then its players'.)
inline bool ResultIsDrawn(int app_type, int seats) { return seats == 1 || RollsDice(app_type); }
// Release 0.7.2, design section 2: at the start of a chain no value is revealed yet and everybody can work the seeds out,
// so an app whose result is drawn can be neither created nor joined below consensus::FirstDrawnBetHeight. The refusal at
// `height`, or empty. An error is this node's (the parameter could not be read), never the sender's.
Result<std::string> EarlyDrawRefusal(database::Database* db, int app_type, int seats, uint32_t height);
// Rule apps_bet_cap_by_inflow: the largest payout one solo bet may have: the stakes bet in its asset in the payout window,
// or kAppBetPayoutFloor (100 whole units) when that is larger.
constexpr int64_t kAppBetPayoutFloor = 100LL * 100000000LL;
inline int64_t SoloBetPayoutCap(int128_t window_inflow) {
    if (window_inflow > std::numeric_limits<int64_t>::max()) return std::numeric_limits<int64_t>::max();   // no payout is larger
    return window_inflow > kAppBetPayoutFloor ? static_cast<int64_t>(window_inflow) : kAppBetPayoutFloor;
}
// Rule apps_keepalive_limited: how long a seat may hold its turn with empty AppMoves (about a day at 15-second blocks).
constexpr uint32_t kAppKeepAliveMaxBlocks = 5760;
// Rule battleship_fleet_shape: can the 100 cells of a board (non-zero = ship) be laid out as the standard fleet, five
// straight ships of 5, 4, 3, 3 and 2 cells, each in one row or one column, no cell in two ships?
bool IsStandardFleet(const std::vector<uint8_t>& cells);

}  // namespace app_rules
}  // namespace transaction
}  // namespace zoobc
