// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Air-gap signing (owner request 2026-11-01). Every transaction a role key signs (the release authority, the
// treasury, a market maker) can be built on the ONLINE machine without the key, signed on an OFFLINE computer that
// shows what it signs, and sent back online:
//
//   online   zbc-cli <command> <params without the key> --unsigned --from <account> [--api URL | --genesis HEX]
//              -> an UNSIGNED file (format zbc-unsigned-v1): the unsigned transaction bytes, the chain's genesis
//                 hash, the digest to sign and a human summary
//   offline  zbc-cli sign-tx <file|folder>... [--yes] [--genesis HEX]
//              -> decodes the bytes ITSELF and refuses a file whose summary, digest, chain or sender does not
//                 match them; shows the summary, asks "sign? [y/N]", writes the SIGNED file (zbc-signed-v1:
//                 the same plus the signature and the exact JSON body the node takes)
//   online   zbc-cli submit <file|folder>... [--api URL] [--wait]
//              -> checks each signature against its bytes and the node's chain before anything is sent; posts
//                 them in file-name order; with --wait each must be in a block before the next is sent (one
//                 transaction per account per block, TX1)
//
// What moves on the USB stick: UNSIGNED and SIGNED files and this program. What never moves: the key. One file
// format and one signer for every role operation (docs/AIRGAP-SIGNING.md). scripts/mac/zbc-anchor writes the
// same UNSIGNED files in Python for the page anchors and the wallet announcement; its summary must be the one
// summarize() below computes from the same bytes, or sign-tx refuses the file.
#ifndef ZOOBC_TOOLS_AIRGAP_H
#define ZOOBC_TOOLS_AIRGAP_H

#include "zoobc/crypto/quantum_account.h"
#include "tx_common.h"
#include "zoobc/common/file_write.h"
#include "zoobc/transaction/batch_rules.h"
#include "zoobc/transaction/block_lines.h"
#include "zoobc/transaction/account_group.h"
#include "zoobc/transaction/app_rules.h"
#include "zoobc/transaction/escrow_request_rules.h"
#include "zoobc/transaction/longevity_rules.h"
#include "zoobc/transaction/multisignature_service.h"
#include "zoobc/transaction/node_ownership.h"
#include "zoobc/transaction/registry_key_proof.h"
#include "zoobc/transaction/release_wait.h"
#include "zoobc/transaction/schedule_rules.h"
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#ifndef _WIN32
#include <termios.h>
#include <unistd.h>
#endif

namespace airgap {
using namespace txc;
using TU = zoobc::util::TransactionUtil;

inline constexpr const char* UNSIGNED_FORMAT = "zbc-unsigned-v1";
inline constexpr const char* SIGNED_FORMAT = "zbc-signed-v1";
// An UNSIGNED file is valid for a day by default (a version-3 transaction, expiry 86400, rule tx_expiry_field):
// it is carried to another computer and back, and a folder of them goes out one block apart. --expiry overrides.
inline constexpr uint32_t DEFAULT_EXPIRY = 86400;
// The wallet update notice (scripts/mac/zbc-anchor --announce-wallet, wallet V1.79+): its value carries a
// signature by the publisher key over this canonical string. An exported notice leaves "sig" empty and
// sign-tx fills it with the same key that signs the transaction (see fill_wallet_notice).
inline constexpr const char* WALLET_NOTICE_PROPERTY = "wallet.release";
inline constexpr const char* WALLET_NOTICE_TAG = "ZBC-UPDATE-NOTICE-v1";

// An error's words as a terminal and a log may carry them: nothing that was typed and may be a key, no control bytes.
inline std::string said(const std::string& s) { return escape_text(without_typed_keys(s), true); }
// A file's name inside a refusal: what was typed is taken out before the name is escaped, never after (an escaped line
// break or tab splits a key in two halves that are each too short to be seen as one).
inline std::string named(const std::string& s) { return shown(without_typed_keys(s)); }

// A refusal carrying the exit code the command leaves with.
struct Refusal : std::runtime_error {
    int code;
    Refusal(int c, const std::string& m) : std::runtime_error(m), code(c) {}
};
[[noreturn]] inline void refuse(int code, const std::string& msg) { throw Refusal(code, msg); }

// ---------------------------------------------------------------------------------------------------------------
// Human formats. The summary is compared field by field between the file and the bytes, and zbc-anchor computes
// it in Python, so every value is a string written exactly as below.
// ---------------------------------------------------------------------------------------------------------------
inline std::string decimal8(int64_t atomic) {
    const bool neg = atomic < 0;
    const uint64_t a = neg ? (uint64_t)(-(atomic + 1)) + 1 : (uint64_t)atomic;
    char buf[48];
    std::snprintf(buf, sizeof(buf), "%s%llu.%08llu", neg ? "-" : "", (unsigned long long)(a / 100000000ULL),
                  (unsigned long long)(a % 100000000ULL));
    return buf;
}
inline std::string zbc_amount(int64_t atomic) { return decimal8(atomic) + " ZBC"; }
inline std::string utc(int64_t ts) {
    std::time_t t = static_cast<std::time_t>(ts);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &t);
#else
    gmtime_r(&t, &tm);
#endif
    char buf[40];
    std::strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S UTC", &tm);
    return buf;
}
inline std::string utc_iso(int64_t ts) {
    std::string s = utc(ts);   // "YYYY-MM-DD HH:MM:SS UTC" -> "YYYY-MM-DDTHH:MM:SSZ"
    return s.substr(0, 10) + "T" + s.substr(11, 8) + "Z";
}
inline std::string hexs(const std::vector<uint8_t>& b) { return bytes_to_hex(b); }
inline std::string lower(std::string s) {
    for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}
inline bool is_hex(const std::string& s) {
    if (s.empty() || s.size() % 2) return false;
    for (char c : s) if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    return true;
}
// Printable means ASCII 0x20-0x7E and at most 512 bytes: shown as text. Anything else is shown by length and
// SHA-256, so a terminal never interprets bytes from a file it is asked to trust. Strings that are not part of the
// summary (the note, a file name, a node's answer) go through shown() / escape_text() (tx_common.h) instead.
inline bool printable(const std::string& s) { return plain_text(s); }
inline std::string sha256_hex(const std::string& s) {
    auto h = zoobc::crypto::Hash::SHA256(std::vector<uint8_t>(s.begin(), s.end()));
    return h.IsOk() ? hexs(h.Value()) : std::string();
}
inline std::string token(int64_t id) { return id == 0 ? std::string("0 (ZBC)") : std::to_string(id); }

inline const std::map<uint32_t, std::string>& type_names() {
    static const std::map<uint32_t, std::string> m = {
        {0,"Empty"},{1,"SendZBC"},{2,"NodeRegistration"},{3,"SetupAccountDataset"},{4,"ApprovalEscrow"},{5,"MultiSignature"},
        {6,"LiquidPayment"},{7,"FeeVoteCommitment"},{8,"DFSCreateFile"},{9,"AddPrepaidStorage"},{10,"IssueToken"},{11,"TransferToken"},
        {12,"MintToken"},{13,"BurnToken"},{14,"FinanceToken"},{15,"CreateTrigger"},{16,"CancelTrigger"},{17,"AttestEvent"},
        {18,"CreateSwapOffer"},{19,"AcceptSwapOffer"},{20,"CancelSwapOffer"},{21,"CreateMarket"},{22,"PlaceOrder"},{23,"CancelOrder"},
        {24,"CreateApp"},{25,"JoinApp"},{26,"AppMove"},{27,"ResignApp"},{28,"ClaimAppTimeout"},{29,"ScheduledTransfer"},
        {30,"CancelSchedule"},{31,"ReassignSchedule"},{32,"RegisterRelease"},{33,"ReleaseAuthorityPropose"},{34,"ReleaseAuthorityAccept"},
        {35,"RevokeRelease"},{36,"RegisterGateway"},{37,"GatewayHeartbeat"},{38,"UnregisterGateway"},{39,"SettleApp"},{40,"StoreFile"},
        {41,"SubmitStorageProof"},{42,"TransferDataset"},{43,"SetDatasetPolicy"},{44,"AcceptDataset"},{45,"DeleteDataset"},
        {46,"RegisterArchival"},{47,"UnregisterArchival"},{48,"RegisterRelay"},{49,"UnregisterRelay"},{50,"SetTransactPolicy"},
        {51,"SetConsensusParam"},{52,"FundLongevity"},{53,"CancelLongevity"},{54,"SetSplitPolicy"},{55,"LinkAccount"},{56,"UnlinkAccount"},
        {57,"SetMemberPermissions"},{58,"TransferGroupControl"},{59,"QueueAttendance"},{60,"EquivocationReport"},{61,"RollCall"},{62,"SpineEquivocationReport"},{63,"CreateVoucher"},{64,"ClaimVoucher"},{65,"ExtendVoucher"},{66,"SetBlockLines"},{68,"ApproveEscrowWhen"},{69,"DeclareSource"},{70,"OfferReplyAllowance"},{71,"AllowanceReply"},
        {257,"SendZBCBatch"},{258,"NodeRegistrationUpdate"},{259,"RemoveAccountDataset"},{260,"EscrowRequest"},{262,"LiquidPaymentStop"},
        {263,"FeeVoteReveal"},{264,"DFSUpdateFile"},{267,"TransferTokenBatch"},{278,"PlaceStopOrder"},{296,"FundStoredFile"},{297,"SubmitStorageProofBatch"},
        {309,"CloseLongevity"},{514,"RemoveNodeRegistration"},{516,"DeclineEscrowRequest"},{520,"DFSDeleteFile"},{770,"ClaimNodeRegistration"},
    };
    return m;
}
inline std::string type_name(uint32_t t) {
    auto it = type_names().find(t);
    return (it == type_names().end() ? std::string("unknown type") : it->second) + " (" + std::to_string(t) + ")";
}

// A typed account (4-byte type, then its key or hash) as a person reads it.
inline std::string account(const std::vector<uint8_t>& a) {
    if (a.empty()) return "none";
    if (a.size() < 4) return "malformed " + hexs(a);
    const int32_t type = (int32_t)((uint32_t)a[0] | ((uint32_t)a[1] << 8) | ((uint32_t)a[2] << 16) | ((uint32_t)a[3] << 24));
    const std::vector<uint8_t> p(a.begin() + 4, a.end());
    if (type == TU::ACCOUNT_TYPE_ZBC && p.size() == 32) return zoobc::crypto::ZoobcAddress::Encode(p, "ZBC");
    if (const std::string quantum = zoobc::crypto::quantum_account::AddressText(a); !quantum.empty()) return quantum;
    if (type == TU::ACCOUNT_TYPE_DATASET && p.size() == 32) return zoobc::crypto::ZoobcAddress::Encode(p, "ZBS");
    if (type == TU::ACCOUNT_TYPE_ETH && p.size() == 20) return zoobc::crypto::EthereumSignature::ToChecksumAddress(p);
    if (type == TU::ACCOUNT_TYPE_NODE && p.size() == 32) return "node " + zoobc::crypto::ZoobcAddress::Encode(p, "ZNK");   // the node's own account
    return zoobc::crypto::AccountTypeName(type) + " account " + hexs(p);
}

// A node as its operator reads it (zoobc-node --show-node-key): the ZNK_ name of its key hash, and the kind of a whole key.
inline std::string node_name(const std::vector<uint8_t>& key_hash) {
    return key_hash.size() == 32 ? zoobc::crypto::ZoobcAddress::Encode(key_hash, "ZNK") : "malformed " + hexs(key_hash);
}
inline std::string node_key_type(const std::vector<uint8_t>& typed_key) {
    auto k = zoobc::crypto::NodePublicKey::FromTyped(typed_key);
    return k.IsOk() ? zoobc::crypto::NodeKeyTypeWord(k.Value().Type()) : "unknown";
}

// ---------------------------------------------------------------------------------------------------------------
// Body decoding: the signer reads the body from the bytes, never from the file's text.
// ---------------------------------------------------------------------------------------------------------------
struct Reader {
    const std::vector<uint8_t>& b;
    size_t o = 0;
    explicit Reader(const std::vector<uint8_t>& bytes) : b(bytes) {}
    void need(size_t n) const { if (o + n > b.size()) throw std::runtime_error("body too short"); }
    uint8_t u8() { need(1); return b[o++]; }
    uint16_t u16() { need(2); uint16_t v = (uint16_t)(b[o] | (b[o + 1] << 8)); o += 2; return v; }
    uint32_t u32() { need(4); uint32_t v = 0; for (int i = 3; i >= 0; --i) v = (v << 8) | b[o + i]; o += 4; return v; }
    uint64_t u64() { need(8); uint64_t v = 0; for (int i = 7; i >= 0; --i) v = (v << 8) | b[o + i]; o += 8; return v; }
    int64_t i64() { return static_cast<int64_t>(u64()); }
    std::vector<uint8_t> bytes(size_t n) { need(n); std::vector<uint8_t> v(b.begin() + o, b.begin() + o + n); o += n; return v; }
    std::string str(size_t n) { auto v = bytes(n); return std::string(v.begin(), v.end()); }
    std::vector<uint8_t> typed() {   // a typed account: 4-byte type, then that type's key length
        need(4);
        const int32_t t = (int32_t)((uint32_t)b[o] | ((uint32_t)b[o + 1] << 8) | ((uint32_t)b[o + 2] << 16) | ((uint32_t)b[o + 3] << 24));
        return bytes(4 + TU::GetAccountPublicKeyLength(t));
    }
    bool done() const { return o == b.size(); }
};

inline void text_field(json& out, const std::string& name, const std::string& v) {
    if (printable(v)) out[name] = v;
    else { out[name + "_bytes"] = std::to_string(v.size()); out[name + "_sha256"] = sha256_hex(v); }
}
inline void optional_survival(Reader& r, json& out, bool flag_byte) {
    if (r.done()) return;
    if (flag_byte) r.u8();
    out["survival"] = zbc_amount(r.i64());
}
inline std::string order_flags(uint8_t f) {
    std::string s = (f & 1) ? "market" : "limit";
    if (f & 2) s += ", post-only";
    if (f & ~3) s += ", other flags " + std::to_string(f & ~3);
    return s;
}
inline std::string unix_or(int64_t t, const char* zero) { return t == 0 ? std::string(zero) : utc(t); }

// The window a block may carry the transaction in after its timestamp: its stated expiry (version 3), else the
// hour (TransactionUtil::ExpiryWindow).
inline int64_t expiry_window(const zoobc::model::Transaction& tx) {
    return (tx.version >= 3 && tx.expiry > 0) ? static_cast<int64_t>(tx.expiry) : 3600;
}

// The last second a transaction INSIDE a MultiSignature may be used, where its kind has one: the release authority's
// four kinds (MultisignatureService::ReleaseInnerTimeProblem). expiry_window above is not read for an inner transaction:
// the chain applies it to the transaction a block carries, the wrapper.
inline std::optional<int64_t> inner_end_time(const zoobc::model::Transaction& it) {
    switch (it.transaction_type) {
        case zoobc::TransactionType::RegisterRelease:
        case zoobc::TransactionType::ReleaseAuthorityPropose:
        case zoobc::TransactionType::ReleaseAuthorityAccept:
        case zoobc::TransactionType::RevokeRelease:
            return it.timestamp + zoobc::constants::RELEASE_INNER_EXPIRY_SECONDS;
        default:
            return std::nullopt;
    }
}
// The same as a signer reads it. Any other inner transaction waits in the chain's state until its signatures are there,
// however long that takes (TransactionExecutor::ExecuteMultiSignature; no step removes a pending one); what can end it is
// a proof or a consent its own body carries. A signature on one with no end is good for ever.
inline std::string inner_valid_until(const zoobc::model::Transaction& it) {
    using T = zoobc::TransactionType;
    if (const auto end = inner_end_time(it)) return utc(*end);
    if (!zoobc::transaction::MultisignatureService::MayCarry(it.transaction_type, 0))
        return "never: a multi-signature account cannot send this kind";
    auto proof_end = [](const std::vector<uint8_t>& raw) -> std::string {
        // account | block hash | block height | typed signature of one of the two lengths, as the node's
        // ParseRawProofOfOwnership reads it (not called: the public tools carry no part of the node's validator)
        using zoobc::crypto::NodeKeyType;
        const size_t message = raw.size() < 4 ? 0 : TU::GetProofOfOwnershipMessageSize(TU::ReadInt32LE(raw.data()));
        if (message < 4 || (raw.size() != message + zoobc::crypto::NodeTypedSignatureSize(NodeKeyType::Ed25519) &&
                            raw.size() != message + zoobc::crypto::NodeTypedSignatureSize(NodeKeyType::MlDsa44)))
            return "unknown: its proof of ownership does not read";
        const uint64_t named = TU::ReadUint32LE(raw.data() + message - 4), life = zoobc::transaction::kProofLifeBlocks;
        return "block " + std::to_string(named + life) + ": its proof of ownership names block " + std::to_string(named) +
               " and is good for " + std::to_string(life) + " blocks";
    };
    auto consent_end = [](uint32_t height) { return "block " + std::to_string(height) + ": the consent it carries ends there"; };
    const std::string unread = "unknown: its body does not read", no_end = "no end: it can be completed at any later time";
    const auto& body = it.transaction_body_bytes;
    switch (it.transaction_type) {
        case T::NodeRegistration: { const auto b = TU::ParseNodeRegistrationBodyBytes(body); return b.IsErr() ? unread : proof_end(b.Value().proof_of_ownership); }
        case T::NodeRegistrationUpdate: { const auto b = TU::ParseUpdateNodeRegistrationBodyBytes(body); return b.IsErr() ? unread : b.Value().raise_by_owner ? no_end : proof_end(b.Value().proof_of_ownership); }
        case T::ClaimNodeRegistration: { const auto b = TU::ParseClaimNodeRegistrationBodyBytes(body); return b.IsErr() ? unread : proof_end(b.Value().proof_of_ownership); }
        case T::LinkAccount: { const auto b = zoobc::transaction::group::ParseLinkBody(body); return b.IsErr() ? unread : consent_end(b.Value().valid_until_height); }
        case T::TransferGroupControl: { const auto b = zoobc::transaction::group::ParseControlBody(body); return b.IsErr() ? unread : consent_end(b.Value().valid_until_height); }
        default: return no_end;
    }
}

inline json decode_body(uint32_t type, const std::vector<uint8_t>& body) {
    json out = json::object();
    Reader r(body);
    try {
        switch (type) {
        case 1: out["amount"] = zbc_amount(r.i64()); break;
        case 3: case 259: {
            text_field(out, "property", r.str(r.u32()));   // raw before (H-1): a property could redraw the screen
            text_field(out, "value", r.str(r.u32()));
            break; }
        case 10: {
            const uint8_t dec = r.u8(), fl = r.u8(); const int64_t sup = r.i64(), bk = r.i64();
            out["decimals"] = std::to_string(dec); out["flags"] = std::to_string(fl);
            out["supply_atomic"] = std::to_string(sup); out["backing"] = zbc_amount(bk);
            text_field(out, "symbol", r.str(r.u16())); text_field(out, "name", r.str(r.u16()));
            optional_survival(r, out, false);
            break; }
        case 11: case 12: case 13:
            out["token_id"] = token(r.i64()); out["amount_atomic"] = std::to_string(r.i64());
            optional_survival(r, out, true);
            break;
        case 14:
            out["token_id"] = token(r.i64());
            if (!r.done()) out["amount"] = zbc_amount(r.i64());
            break;
        case 6: {   // LiquidPayment: amount, minutes, and the coin when it is not ZBC (TransactionUtil::ParseLiquidPaymentBodyBytes)
            auto lp = TU::ParseLiquidPaymentBodyBytes(body);
            if (lp.IsErr()) throw std::runtime_error(lp.GetError().ToString());
            const auto& v = lp.Value();
            out["token_id"] = token(v.token_id);
            out[v.token_id == 0 ? "amount" : "amount_atomic"] = v.token_id == 0 ? zbc_amount(v.amount) : std::to_string(v.amount);
            out["complete_minutes"] = std::to_string(v.complete_minutes);
            return out; }
        case 262: out["liquid_payment_id"] = std::to_string(r.i64()); break;
        case 18: {
            out["give_token"] = token(r.i64()); out["give_amount_atomic"] = std::to_string(r.i64());
            out["want_token"] = token(r.i64()); out["want_amount_atomic"] = std::to_string(r.i64());
            out["expiry"] = unix_or(r.i64(), "none");
            if (!r.done()) { const uint32_t n = r.u32(); out["counterparty"] = account(r.bytes(n)); }
            else out["counterparty"] = "anyone (open offer)";
            break; }
        case 20: out["offer_id"] = std::to_string(r.i64()); break;
        case 21:
            out["base_token"] = token(r.i64()); out["quote_token"] = token(r.i64());
            out["deposit_atomic"] = std::to_string(r.i64());
            break;
        case 22: {
            out["market_id"] = std::to_string(r.i64());
            const uint8_t side = r.u8();
            out["side"] = side == 0 ? "buy" : side == 1 ? "sell" : "unknown (" + std::to_string(side) + ")";
            out["price"] = decimal8(r.i64());
            out["amount_atomic"] = std::to_string(r.i64());
            out["flags"] = order_flags(r.u8());
            out["expiry"] = unix_or(r.i64(), "good till cancelled");
            break; }
        case 278: {   // PlaceStopOrder (rule exchange_stop_orders): a PlaceOrder's 34 bytes, the trigger price, the direction
            out["market_id"] = std::to_string(r.i64());
            const uint8_t side = r.u8();
            out["side"] = side == 0 ? "buy" : side == 1 ? "sell" : "unknown (" + std::to_string(side) + ")";
            out["price"] = decimal8(r.i64());
            out["amount_atomic"] = std::to_string(r.i64());
            out["flags"] = order_flags(r.u8());
            out["expiry"] = unix_or(r.i64(), "good till cancelled");
            out["trigger_price"] = decimal8(r.i64());
            const uint8_t dir = r.u8();
            out["fires_when"] = dir == 0 ? "a trade is at or below the trigger price" : dir == 1 ? "a trade is at or above the trigger price"
                                                                                                 : "unknown direction (" + std::to_string(dir) + ")";
            break; }
        case 63: {   // CreateVoucher (rule claimable_voucher): lifetime_blocks u32 | count u16 | count x [claim key 32 | amount i64]
            // Rule voucher_holds_tokens: the token form carries token_id i64 after the count (14 + 40 x count bytes).
            out["lifetime_blocks"] = r.u32();
            const uint32_t n = r.u16();
            const bool token = body.size() == 14 + static_cast<size_t>(n) * 40;
            out["holds"] = token ? "token " + std::to_string(r.i64()) + " (the amounts are its units)" : std::string("ZBC");
            json vs = json::array();
            for (uint32_t i = 0; i < n; i++) {   // a token's units are shown as units: the signer does not know its decimals
                json v; v["claim_key"] = hexs(r.bytes(32));
                if (token) v["units"] = std::to_string(r.i64()); else v["amount"] = decimal8(r.i64());
                vs.push_back(v);
            }
            out["vouchers"] = vs;
            break; }
        case 64: out["create_tx_id"] = std::to_string(r.i64()); break;   // ClaimVoucher: the voucher's creating transaction
        case 65: {   // ExtendVoucher (rule voucher_life_extended): create_tx_id i64 | claim key 32 | extra_blocks u32
            out["create_tx_id"] = std::to_string(r.i64());
            out["claim_key"] = hexs(r.bytes(32));
            out["extra_blocks"] = r.u32();
            out["pays"] = "the record's rent for the added blocks, and the claim allowance's top-up when fees rose";
            break; }
        case 68: {   // ApproveEscrowWhen (rule escrow_approved_by_fact): escrow hash 32 | until_height u32 | fact u8 | its fields
            out["escrow_hash"] = hexs(r.bytes(32));
            out["until_height"] = r.u32();
            const uint8_t fact = r.u8();
            if (fact == 1) { out["fact"] = "height"; out["height"] = r.u32(); }
            else if (fact == 2) { out["fact"] = "event"; text_field(out, "event_id", r.str(r.u8())); text_field(out, "value", r.str(r.u8())); }
            else if (fact == 3) { out["fact"] = "app"; out["app_id"] = std::to_string(r.i64()); const uint8_t n = r.u8();
                                  out["winner"] = n == 0 ? std::string("(a draw)") : account(r.bytes(n)); }
            else if (fact == 4) { out["fact"] = "payment"; const int64_t token = r.i64(); out["token_id"] = std::to_string(token);
                                  const int64_t least = r.i64(); out["min_amount"] = token == 0 ? decimal8(least) : std::to_string(least);
                                  out["from"] = account(r.bytes(r.u8())); out["to"] = account(r.bytes(r.u8())); }
            else if (fact == 5) { out["fact"] = "escrow approved"; out["other_escrow_hash"] = hexs(r.bytes(32)); }
            else throw std::runtime_error("fact " + std::to_string(fact) + " is not one of 1-5");
            out["pays"] = "the trigger's rent to until_height, to the longevity pool";
            break; }
        case 69: {   // DeclareSource (rule outside_sources)
            text_field(out, "url", r.str(r.u16()));
            text_field(out, "pointer", r.str(r.u8()));
            out["first_height"] = r.u32();
            out["interval"] = r.u32();
            out["rounds"] = r.u16();
            const uint8_t form = r.u8();
            out["form"] = form == 0 ? "number" : form == 1 ? "text" : "unknown (" + std::to_string(form) + ")";
            out["decimals"] = r.u8();
            out["pays"] = "the source's rent and its rounds' duties, to the longevity pool";
            break; }
        case 70: {   // OfferReplyAllowance (rule reply_allowance): amount i64 | replies u16 | lifetime_blocks u32
            out["allowance"] = decimal8(r.i64());
            out["replies"] = r.u16();
            out["lifetime_blocks"] = r.u32();
            out["pays"] = "the recipient's replies' fees, out of the allowance; the rest comes back to you at its end";
            break; }
        case 71: out["offer_tx_id"] = std::to_string(r.i64()); break;   // AllowanceReply: the offer whose allowance pays its fee
        case 23: out["order_id"] = std::to_string(r.i64()); break;
        case 32: {
            text_field(out, "release_version", r.str(r.u32()));
            out["manifest_hash"] = hexs(r.bytes(32));
            out["release_address"] = account(r.typed());
            // Rule release_names_its_wait: four bytes after the address are the blocks the release's rules wait.
            if (r.o + 4 == r.b.size()) {
                const uint32_t wait = r.u32();
                // 0 or above the most is no wait a node takes (release_wait::SplitTail): the body is malformed, never "0 blocks"
                if (wait == 0 || wait > zoobc::constants::RELEASE_WAIT_MAX_BLOCKS)
                    throw std::runtime_error("activation_wait " + std::to_string(wait) + " is malformed: a wait is 1 to " +
                                             std::to_string(zoobc::constants::RELEASE_WAIT_MAX_BLOCKS) +
                                             " blocks (absent for the chain's floor), and a node refuses this body");
                out["activation_wait"] = std::to_string(wait);
                out["rules_switch_on"] = zoobc::transaction::release_wait::SwitchLine(wait);
            }   // no wait named: the summary is the one it always was (an UNSIGNED file made before reads the same)
            break;
        }
        case 33: out["new_authority"] = account(r.typed()); break;
        case 34: break;
        case 35: text_field(out, "release_version", r.str(r.u32())); break;
        case 36:   // RegisterGateway: key | domain | url [| the gateway key's 64-byte proof, rule registry_key_proof_of_possession]
            out["gateway_key"] = hexs(r.bytes(32));
            text_field(out, "domain", r.str(r.u32())); text_field(out, "url", r.str(r.u32()));
            if (!r.done()) { r.bytes(zoobc::transaction::registry_key_proof::kSignatureBytes); out["key_proof"] = "signed by the gateway key"; }
            break;
        case 38: out["gateway_key"] = hexs(r.bytes(32)); break;
        case 257: {
            auto p = zoobc::transaction::batch::ParsePayments(body);
            if (p.IsErr()) throw std::runtime_error(p.GetError().ToString());
            json list = json::array(); int64_t total = 0;
            for (const auto& x : p.Value()) { list.push_back({{"recipient", account(x.recipient)}, {"amount", zbc_amount(x.amount)}}); total += x.amount; }
            out["payments"] = list; out["total"] = zbc_amount(total);
            return out; }
        case 267: {
            auto p = zoobc::transaction::batch::ParseTokenTransfers(body);
            if (p.IsErr()) throw std::runtime_error(p.GetError().ToString());
            json list = json::array();
            for (const auto& x : p.Value())
                list.push_back({{"token_id", token(x.token_id)}, {"recipient", account(x.recipient)}, {"amount_atomic", std::to_string(x.amount)}});
            out["transfers"] = list;
            return out; }
        // ---- every other type the node accepts: the node's own parsers where it has them, else its layout ----
        case 0: case 61: if (!body.empty()) throw std::runtime_error("this type carries no body"); break;
        case 2: {
            auto b = TU::ParseNodeRegistrationBodyBytes(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["node_key"] = hexs(b.Value().typed_node_key);   // type(1) ‖ key; below, its hash, which names the node everywhere else
            out["node"] = node_name(b.Value().node_public_key); out["node_key_type"] = node_key_type(b.Value().typed_node_key);
            out["node_public_key"] = hexs(b.Value().node_public_key); out["owner"] = account(b.Value().account_address);
            out["locked_balance"] = zbc_amount(b.Value().locked_balance);
            out["proof_of_ownership_sha256"] = sha256_hex(std::string(b.Value().proof_of_ownership.begin(), b.Value().proof_of_ownership.end()));
            return out; }
        case 258: {
            auto b = TU::ParseUpdateNodeRegistrationBodyBytes(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["node"] = node_name(b.Value().node_public_key);
            out["node_public_key"] = hexs(b.Value().node_public_key); out["locked_balance"] = zbc_amount(b.Value().locked_balance);
            if (!b.Value().new_node_public_key.empty()) {
                out["new_node"] = node_name(b.Value().new_node_public_key); out["new_node_key_type"] = node_key_type(b.Value().new_typed_node_key);
                out["new_node_key"] = hexs(b.Value().new_typed_node_key); out["new_node_public_key"] = hexs(b.Value().new_node_public_key);
            }
            if (b.Value().raise_by_owner) out["raise"] = "by the node's owner, no proof of the node's key (rule node_raise_by_owner)";
            else out["proof_of_ownership_sha256"] = sha256_hex(std::string(b.Value().proof_of_ownership.begin(), b.Value().proof_of_ownership.end()));
            return out; }
        case 514: {
            auto b = TU::ParseRemoveNodeRegistrationBodyBytes(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["node"] = node_name(b.Value().node_public_key); out["node_public_key"] = hexs(b.Value().node_public_key);
            return out; }
        case 770: {
            auto b = TU::ParseClaimNodeRegistrationBodyBytes(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["node"] = node_name(b.Value().node_public_key); out["node_public_key"] = hexs(b.Value().node_public_key);
            out["proof_of_ownership_sha256"] = sha256_hex(std::string(b.Value().proof_of_ownership.begin(), b.Value().proof_of_ownership.end()));
            return out; }
        case 4: {
            auto b = TU::ParseApprovalEscrowBodyBytes(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            const auto a = b.Value().approval;
            out["approval"] = a == zoobc::model::EscrowApproval::Approve ? "approve" : a == zoobc::model::EscrowApproval::Reject ? "reject" : "expire";
            out["escrowed_transaction_hash"] = hexs(b.Value().transaction_hash);
            // Rule escrow_every_kind: the approval of an escrow on a Deferred kind states the size of the effect it applies
            // (the 42-byte body), which its block counts. Only an approval states one; the chain refuses any other.
            if (b.Value().stated) {
                if (a != zoobc::model::EscrowApproval::Approve)
                    throw std::runtime_error("ApprovalEscrow: only an approval states the size of the effect it applies; a reject or an expire has the 36-byte body");
                out["effect_bytes"] = std::to_string(b.Value().effect_bytes);
                out["effect_actions"] = std::to_string(b.Value().effect_actions);
            }
            return out; }
        case 260: {
            auto b = TU::ParseEscrowRequestBodyBytes(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            const auto& v = b.Value();
            out["proposed_payer"] = account(v.proposed_sender); out["proposed_amount"] = zbc_amount(v.proposed_amount);
            out["approver"] = account(v.approver_address); out["commission"] = zbc_amount(v.commission);
            out["escrow_timeout"] = std::to_string(v.timeout); text_field(out, "instruction", v.instruction);
            out["request_expiry_blocks"] = std::to_string(v.expiry);
            return out; }
        case 516: {
            auto b = zoobc::transaction::ParseDeclineEscrowRequestBody(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["target_id"] = std::to_string(b.Value().request_id);
            out["target"] = b.Value().target == zoobc::transaction::DeclineTarget::Escrow ? "escrow" : "request";
            text_field(out, "reason", b.Value().reason);
            return out; }
        case 5: {
            auto b = zoobc::transaction::MultisignatureService::ParseBodyBytes(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            const auto& v = b.Value();
            if (v.multi_signature_info) {
                out["minimum_signatures"] = std::to_string(v.multi_signature_info->minimum_signatures);
                json ps = json::array();
                for (const auto& a : v.multi_signature_info->addresses) ps.push_back(account(a));
                out["participants"] = ps;
            }
            if (!v.unsigned_transaction_bytes.empty()) {   // what the multisig account would do: shown like any transaction
                auto inner = zoobc::transaction::MultisignatureService::ParseInnerTransaction(v.unsigned_transaction_bytes);
                if (inner.IsErr()) throw std::runtime_error("inner transaction: " + inner.GetError().ToString());
                const auto& it = inner.Value();
                out["inner_transaction"] = type_name(static_cast<uint32_t>(it.transaction_type));
                out["inner_sender"] = account(it.sender_account_address);
                out["inner_recipient"] = account(it.recipient_account_address);
                out["inner_fee"] = zbc_amount(it.fee);
                // The rest of the inner envelope, as a top-level transaction's is shown: an escrow on it is held from the
                // multisig account and pays its approver the commission (rule multisig_inner_escrow).
                out["inner_valid_until"] = inner_valid_until(it);
                if (it.survival != 0) out["inner_survival"] = zbc_amount(it.survival);
                if (it.escrow) {
                    const auto& e = *it.escrow;
                    out["inner_escrow_approver"] = account(e.approver_address);
                    out["inner_escrow_commission"] = zbc_amount(e.commission);
                    out["inner_escrow_timeout"] = utc(e.timeout);
                    if (!e.instruction.empty()) text_field(out, "inner_escrow_instruction", e.instruction);
                    if (e.multi_party) out["inner_escrow_request_id"] = std::to_string(e.escrow_request_id);
                }
                if (!it.message.empty()) {
                    const std::string m(it.message.begin(), it.message.end());
                    if (printable(m)) out["inner_message"] = m; else out["inner_message_hex"] = hexs(it.message);
                }
                const json ib = decode_body(static_cast<uint32_t>(it.transaction_type), it.transaction_body_bytes);
                if (ib.contains("not_decoded")) throw std::runtime_error("inner transaction: " + ib["not_decoded"].get<std::string>());
                out["inner_body"] = ib.dump(-1, ' ', false, json::error_handler_t::replace);
            }
            if (v.signature_info) out["signatures_carried"] = std::to_string(v.signature_info->signatures.size());
            return out; }
        case 7: {
            auto b = TU::ParseFeeVoteCommitBodyBytes(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["vote_hash"] = hexs(b.Value().vote_hash);
            return out; }
        case 263: {
            auto b = TU::ParseFeeVoteRevealBodyBytes(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["fee_vote"] = std::to_string(b.Value().fee_vote_info.fee_vote);
            out["recent_block_height"] = std::to_string(b.Value().fee_vote_info.recent_block_height);
            out["recent_block_hash"] = hexs(b.Value().fee_vote_info.recent_block_hash);
            return out; }
        case 60: {
            auto b = TU::ParseEquivocationReportBodyBytes(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["header_1_sha256"] = sha256_hex(std::string(b.Value().header1.begin(), b.Value().header1.end()));
            out["header_2_sha256"] = sha256_hex(std::string(b.Value().header2.begin(), b.Value().header2.end()));
            // One header signed twice is a double signature too: the two hashes above are then equal and these differ.
            out["signature_1_sha256"] = sha256_hex(std::string(b.Value().signature1.begin(), b.Value().signature1.end()));
            out["signature_2_sha256"] = sha256_hex(std::string(b.Value().signature2.begin(), b.Value().signature2.end()));
            return out; }
        case 62: {
            auto b = TU::ParseSpineEquivocationReportBodyBytes(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["spine_height"] = std::to_string(b.Value().spine_height);
            out["reported_node"] = node_name(b.Value().node_public_key); out["reported_node_public_key"] = hexs(b.Value().node_public_key);
            out["header_sha256"] = sha256_hex(std::string(b.Value().header.begin(), b.Value().header.end()));
            return out; }
        case 8: case 264:   // DFSCreateFile / DFSUpdateFile: u32 path_len | path | u32 content_len | content
            text_field(out, "path", r.str(r.u32()));
            { const std::string c = r.str(r.u32()); out["content_bytes"] = std::to_string(c.size()); out["content_sha256"] = sha256_hex(c); }
            break;
        case 520: text_field(out, "path", r.str(r.u32())); break;
        case 9: out["amount"] = zbc_amount(r.i64()); break;
        case 15:   // CreateTrigger: fire height, amount locked now, optional oracle event id
            out["fire_height"] = std::to_string(r.i64()); out["amount"] = zbc_amount(r.i64());
            if (!r.done()) text_field(out, "event_id", r.str(r.u32()));
            break;
        case 16: out["trigger_id"] = std::to_string(r.i64()); break;
        case 17:   // AttestEvent: u32 len | event id | u32 len | value
            text_field(out, "event_id", r.str(r.u32())); text_field(out, "value", r.str(r.u32()));
            break;
        case 19:   // AcceptSwapOffer: the offer id, and from rule swap_accept_terms the terms the taker saw (give = what the maker gives)
            out["offer_id"] = std::to_string(r.i64());
            if (!r.done()) {
                out["give_token"] = token(r.i64()); out["give_amount_atomic"] = std::to_string(r.i64());
                out["want_token"] = token(r.i64()); out["want_amount_atomic"] = std::to_string(r.i64());
            }
            break;
        case 24: {
            zoobc::model::CreateAppTransactionBody b;
            if (!zoobc::transaction::app_rules::ParseCreateAppBody(body, b)) throw std::runtime_error("not a CreateApp body");
            out["app_type"] = std::to_string(b.app_type); out["stake_token"] = token(b.stake_token_id);
            out["stake_amount_atomic"] = std::to_string(b.stake_amount); out["seats"] = std::to_string(b.seats);
            out["params_hex"] = hexs(b.params);
            out["opponent"] = b.opponent_address.empty() ? std::string("anyone (open)") : account(b.opponent_address);
            out["channel"] = std::to_string(b.channel);
            return out; }
        case 25: case 27: case 28: {
            int64_t id = 0;
            if (!zoobc::transaction::app_rules::ParseAppIdBody(body, id)) throw std::runtime_error("not an app id");
            out["app_id"] = std::to_string(id);
            return out; }
        case 26: {
            zoobc::model::AppMoveTransactionBody b;
            if (!zoobc::transaction::app_rules::ParseAppMoveBody(body, b)) throw std::runtime_error("not an AppMove body");
            out["app_id"] = std::to_string(b.app_id); out["move_hex"] = hexs(b.move_bytes);
            return out; }
        case 39: {
            zoobc::model::SettleAppTransactionBody b;
            if (!zoobc::transaction::app_rules::ParseSettleAppBody(body, b)) throw std::runtime_error("not a SettleApp body");
            out["app_id"] = std::to_string(b.app_id); out["final_seq"] = std::to_string(b.final_seq);
            out["moves"] = std::to_string(b.moves.size());
            return out; }
        case 29: {
            zoobc::transaction::ScheduledTransferBody b;
            if (!zoobc::transaction::schedule_rules::ParseScheduledTransfer(body, b)) throw std::runtime_error("not a ScheduledTransfer body");
            out["token_id"] = token(b.token_id);
            out[b.token_id == 0 ? "per_fire_amount" : "per_fire_amount_atomic"] = b.token_id == 0 ? zbc_amount(b.per_fire_amount) : std::to_string(b.per_fire_amount);
            out["remaining_fires"] = std::to_string(b.remaining_fires); out["interval_seconds"] = std::to_string(b.interval_seconds);
            out["cliff_seconds"] = std::to_string(b.cliff_seconds); out["end_time"] = unix_or(b.end_time, "none");
            out["funding_mode"] = b.funding_mode == 0 ? "locked now" : "pulled at each fire";
            out["cancel_policy"] = std::to_string(b.cancel_policy);
            return out; }
        case 30: out["schedule_id"] = std::to_string(r.i64()); break;
        case 31: out["schedule_id"] = std::to_string(r.i64()); out["new_recipient"] = account(r.typed()); break;
        case 37:   // GatewayHeartbeat: gateway key | reference height | reference hash | the gateway key's signature
            out["gateway_key"] = hexs(r.bytes(32)); out["reference_height"] = std::to_string(r.u32());
            out["reference_block_hash"] = hexs(r.bytes(32)); r.bytes(64);
            break;
        case 40: {   // StoreFile: root | total | piece size | deposit | piece count | ids [| access flags | allow list]
            out["file_root"] = hexs(r.bytes(32)); out["total_size"] = std::to_string(r.i64());
            out["piece_size"] = std::to_string(r.u32()); out["deposit"] = zbc_amount(r.i64());
            const uint32_t n = r.u32(); out["piece_count"] = std::to_string(n); r.bytes(static_cast<size_t>(n) * 32);
            if (!r.done()) {
                const uint8_t fl = r.u8();
                out["access"] = (fl & 1) ? "owner only" : "public";
                if (fl & 2) { json al = json::array(); const uint8_t c = r.u8(); for (uint8_t i = 0; i < c; ++i) al.push_back(account(r.bytes(r.u8()))); out["allow"] = al; }
            }
            break; }
        case 41: out["piece_id"] = hexs(r.bytes(32)); out["epoch"] = std::to_string(r.u64()); out["proof"] = hexs(r.bytes(32)); break;
        case 297: {
            auto p = zoobc::transaction::batch::ParseStorageProofs(body);
            if (p.IsErr()) throw std::runtime_error(p.GetError().ToString());
            out["epoch"] = std::to_string(p.Value().epoch); out["proofs"] = std::to_string(p.Value().proofs.size());
            return out; }
        case 42: out["object_id"] = hexs(r.bytes(32)); out["new_owner"] = account(r.typed()); break;
        case 43: {
            out["object_id"] = hexs(r.bytes(32)); const uint8_t m = r.u8();
            out["mode"] = m == 0 ? "private" : m == 1 ? "open" : m == 2 ? "public" : m == 3 ? "public and final" : "unknown (" + std::to_string(m) + ")";
            break; }
        case 44: case 45: out["object_id"] = hexs(r.bytes(32)); break;
        case 46:   // RegisterArchival: the node's key hash | domain | url
            { const auto h = r.bytes(32); out["node"] = node_name(h); out["node_public_key"] = hexs(h); }
            text_field(out, "domain", r.str(r.u32())); text_field(out, "url", r.str(r.u32()));
            break;
        case 48: {   // RegisterRelay: relay key | gateway key | domain | url [| the relay key's 64-byte proof]
            out["relay_key"] = hexs(r.bytes(32)); out["gateway_key"] = hexs(r.bytes(32));
            text_field(out, "domain", r.str(r.u32())); text_field(out, "url", r.str(r.u32()));
            if (!r.done()) { r.bytes(zoobc::transaction::registry_key_proof::kSignatureBytes); out["key_proof"] = "signed by the relay key"; }
            break; }
        case 47: { const auto h = r.bytes(32); out["node"] = node_name(h); out["key"] = hexs(h); break; }
        case 49: out["key"] = hexs(r.bytes(32)); break;
        case 50: {
            const uint16_t mask = r.u16();
            static const char* names[] = {"payments", "apps", "tokens", "exchange", "data", "escrow", "node", "bridge", "governance"};
            json refused = json::array();
            for (int i = 0; i < 16; ++i) if (mask & (1u << i)) refused.push_back(i < 9 ? std::string(names[i]) : "category " + std::to_string(i));
            out["refused_categories"] = refused;
            break; }
        case 66: {   // SetBlockLines (rule block_lines): each line in words; an account is named by its entry (a hash)
            namespace bl = zoobc::transaction::block_lines;
            auto lines = bl::ParseBody(body);
            if (lines.IsErr()) throw std::runtime_error(lines.GetError().message);
            json ls = json::array();
            for (const auto& l : lines.Value()) {
                const std::string from = l.who == bl::Who::Everybody ? "everybody" : l.who == bl::Who::Me ? "me"
                                                                                 : "the account of entry " + hexs(l.entry);
                if (l.who == bl::Who::Me) ls.push_back(std::string(l.op == bl::Op::Remove ? "remove: " : "") + "I never send " + bl::KindName(l.kind));
                else ls.push_back(std::string(l.op == bl::Op::Remove ? "remove the line about " : std::string(bl::OpName(l.op)) + " ") +
                                  bl::KindName(l.kind) + " from " + from);
            }
            out["lines"] = ls;
            return out; }
        case 51: text_field(out, "parameter", r.str(r.u32())); out["value"] = std::to_string(r.i64()); break;
        case 52: {
            zoobc::transaction::longevity_rules::FundBody b;
            if (!zoobc::transaction::longevity_rules::ParseFundBody(body, body.size() == 28, b)) throw std::runtime_error("not a FundLongevity body");
            out["target_tx_id"] = std::to_string(b.target); out["amount"] = zbc_amount(b.amount);
            if (b.stated) { out["target_height"] = std::to_string(b.target_height); out["target_bytes"] = std::to_string(b.target_bytes); }
            return out; }
        case 53: case 309: out["target_tx_id"] = std::to_string(r.i64()); break;
        case 54: {   // SetSplitPolicy: count | count x [addr_len | address | share bp]
            const uint8_t n = r.u8();
            if (n == 0) { out["policy"] = "cleared"; break; }
            json rs = json::array(); uint32_t sum = 0;
            for (uint8_t i = 0; i < n; ++i) { auto a = r.bytes(r.u8()); const uint16_t bp = r.u16(); sum += bp;
                char share[24]; std::snprintf(share, sizeof(share), "%u.%02u %%", bp / 100u, bp % 100u);
                rs.push_back({{"recipient", account(a)}, {"share", share}}); }
            out["forwarded_to"] = rs; out["stays_in_account"] = std::to_string(10000 - std::min<uint32_t>(sum, 10000)) + " bp";
            break; }
        case 55: {
            auto b = zoobc::transaction::group::ParseLinkBody(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["member"] = account(b.Value().member); out["valid_until_height"] = std::to_string(b.Value().valid_until_height);
            out["link_seq"] = std::to_string(b.Value().link_seq);
            return out; }
        case 58: {
            auto b = zoobc::transaction::group::ParseControlBody(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["new_controller"] = account(b.Value().new_controller); out["valid_until_height"] = std::to_string(b.Value().valid_until_height);
            out["link_seq"] = std::to_string(b.Value().link_seq);
            return out; }
        case 56: {
            auto b = zoobc::transaction::group::ParseUnlinkBody(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["member"] = account(b.Value().member);
            return out; }
        case 57: {
            auto b = zoobc::transaction::group::ParsePermissionsBody(body);
            if (b.IsErr()) throw std::runtime_error(b.GetError().ToString());
            out["member"] = account(b.Value().member); out["flags"] = std::to_string(b.Value().flags);
            out["spend_limit"] = b.Value().spend_limit ? zbc_amount(b.Value().spend_limit) : std::string("no limit");
            out["period_blocks"] = std::to_string(b.Value().period_blocks);
            return out; }
        case 59: out["block_height"] = std::to_string(r.u32()); out["block_hash"] = hexs(r.bytes(32)); break;
        case 296: out["file_root"] = hexs(r.bytes(32)); out["amount"] = zbc_amount(r.i64()); break;
        default:
            return json{{"not_decoded", "this signer does not decode type " + std::to_string(type) + ": check the body another way"},
                        {"body_bytes", std::to_string(body.size())}, {"body_hex", hexs(body)}};
        }
    } catch (const std::exception& e) {
        return json{{"not_decoded", std::string("the body does not read as this type: ") + e.what()},
                    {"body_bytes", std::to_string(body.size())}, {"body_hex", hexs(body)}};
    }
    if (!r.done()) out["trailing_bytes_hex"] = hexs(std::vector<uint8_t>(body.begin() + r.o, body.end()));
    return out;
}

// What a person must see before signing, computed from the bytes alone.
inline json summarize(const zoobc::model::Transaction& tx) {
    const uint32_t type = static_cast<uint32_t>(tx.transaction_type);
    json s = {
        {"transaction", type_name(type)},
        {"sender", account(tx.sender_account_address)},
        {"recipient", account(tx.recipient_account_address)},
        {"fee", zbc_amount(tx.fee)},
        {"timestamp", utc(tx.timestamp)},
        {"valid_until", utc(tx.timestamp + expiry_window(tx))},
        {"body", decode_body(type, tx.transaction_body_bytes)},
    };
    if (tx.survival != 0) s["survival"] = zbc_amount(tx.survival);
    if (tx.escrow) {
        const auto& e = *tx.escrow;
        json ej = {{"approver", account(e.approver_address)}, {"commission", zbc_amount(e.commission)}, {"timeout", utc(e.timeout)}};
        if (!e.instruction.empty()) text_field(ej, "instruction", e.instruction);
        if (e.multi_party) ej["escrow_request_id"] = std::to_string(e.escrow_request_id);
        s["escrow"] = ej;
    }
    if (!tx.message.empty()) {
        const std::string m(tx.message.begin(), tx.message.end());
        if (printable(m)) s["message"] = m; else s["message_hex"] = hexs(tx.message);
    }
    return s;
}

// The unsigned bytes as a transaction: they must read as one, and serialise back to exactly themselves (no
// trailing bytes, nothing the parser skipped), or what the signer shows is not what it would sign.
inline zoobc::model::Transaction parse_exact(const std::vector<uint8_t>& bytes) {
    auto p = TU::ParseTransactionBytes(bytes, false);
    if (p.IsErr()) refuse(exit_code::VERIFY_FAILED, "the bytes are not a transaction: " + p.GetError().ToString());
    auto back = TU::GetTransactionBytes(p.Value(), false);
    if (back.IsErr() || back.Value() != bytes)
        refuse(exit_code::VERIFY_FAILED, "the bytes are not exactly one transaction (extra or unreadable bytes)");
    return p.Value();
}

// The JSON body POST /api/v1/transactions takes: what build_json_payload writes for the same transaction.
inline json payload_of(const zoobc::model::Transaction& tx, const std::vector<uint8_t>& signature) {
    json p = {
        {"version", tx.version},
        {"timestamp", tx.timestamp},
        {"sender_account_address", hexs(tx.sender_account_address)},
        {"recipient_account_address", hexs(tx.recipient_account_address)},
        {"transaction_type", static_cast<uint32_t>(tx.transaction_type)},
        {"fee", tx.fee},
        {"transaction_body_bytes", hexs(tx.transaction_body_bytes)},
        {"signature", hexs(signature)},
    };
    if (!tx.message.empty()) p["message_hex"] = hexs(tx.message);
    if (tx.escrow) {
        const auto& e = *tx.escrow;
        json ej = {{"approver_address", hexs(e.approver_address)}, {"commission", e.commission}, {"timeout", e.timeout}};
        if (!e.instruction.empty()) ej["instruction"] = e.instruction;
        if (e.multi_party) { ej["multi_party"] = true; ej["escrow_request_id"] = std::to_string(e.escrow_request_id); }
        p["escrow"] = ej;
    }
    if (tx.version >= 2) p["survival"] = tx.survival;
    if (tx.version >= 3) p["expiry"] = tx.expiry;
    return p;
}

inline std::vector<uint8_t> digest_for(const std::vector<uint8_t>& bytes, const std::vector<uint8_t>& genesis) {
    auto d = TU::SigningDigest(bytes, genesis);
    if (d.IsErr()) refuse(exit_code::INTERNAL, "digest: " + d.GetError().ToString());
    return d.Value();
}

// ---------------------------------------------------------------------------------------------------------------
// --unsigned: the UNSIGNED file (run_transaction hands the bytes here instead of signing them)
// ---------------------------------------------------------------------------------------------------------------
inline std::string default_note() {
    return "Air-gap signing: carry this file to the offline computer and run `zbc-cli sign-tx <this file>`; "
           "bring the SIGNED file back and run `zbc-cli submit <signed file> --wait`.";
}

inline int emit_unsigned(const ParsedParams& params, const std::vector<uint8_t>& tx_bytes,
                         const std::function<void(const std::string&)>& emit_error) {
    try {
        const auto& ctx = signing_context();
        if (ctx.version != 2 || ctx.genesis_hash.size() != 32)
            return fail(emit_error, exit_code::USAGE,
                        "--unsigned signs for one chain (signing v2): give --genesis <64 hex>, or --api a node of that chain");
        const auto tx = parse_exact(tx_bytes);
        if (tx.sender_account_address.size() != 36 || tx.sender_account_address[0] || tx.sender_account_address[1] ||
            tx.sender_account_address[2] || tx.sender_account_address[3])
            return fail(emit_error, exit_code::USAGE, "--unsigned: the sender must be a ZBC_ account (an Ed25519 key signs it)");
        json doc = {
            {"format", UNSIGNED_FORMAT},
            {"chain_genesis", hexs(ctx.genesis_hash)},
            {"signing_version", 2},
            {"tx_type", static_cast<uint32_t>(tx.transaction_type)},
            {"command", params.unsigned_command},
            {"sender_account_address", hexs(tx.sender_account_address)},
            {"unsigned_tx_hex", hexs(tx_bytes)},
            {"digest", hexs(digest_for(tx_bytes, ctx.genesis_hash))},
            {"summary", summarize(tx)},
            {"created", utc_iso(static_cast<int64_t>(std::time(nullptr)))},
            {"note", params.unsigned_note.empty() ? default_note() : params.unsigned_note},
        };
        std::cout << doc.dump(2) << std::endl;
        return exit_code::OK;
    } catch (const Refusal& r) {
        return fail(emit_error, r.code, r.what());
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Files: one, several, or every *.json of a folder (not recursive), in name order.
// ---------------------------------------------------------------------------------------------------------------
struct Loaded {
    std::string path;
    json doc;
};
inline std::vector<Loaded> load_files(const std::vector<std::string>& args, const std::string& want_format, bool& from_folder) {
    namespace fs = std::filesystem;
    std::vector<Loaded> out;
    from_folder = false;
    for (const auto& a : args) {
        std::error_code ec;
        std::vector<std::string> paths;
        const bool folder = fs::is_directory(a, ec);
        if (folder) {
            from_folder = true;
            for (const auto& e : fs::directory_iterator(a, ec))
                if (e.is_regular_file() && e.path().extension() == ".json") paths.push_back(e.path().string());
            std::sort(paths.begin(), paths.end());
        } else if (fs::is_regular_file(a, ec)) {
            paths.push_back(a);
        } else {
            refuse(exit_code::USAGE, "no such file or folder: " + named(a));
        }
        for (const auto& p : paths) {
            std::ifstream f(p);
            std::stringstream ss; ss << f.rdbuf();
            json d = json::parse(ss.str(), nullptr, false);
            const std::string fmt = (d.is_object() && d.contains("format") && d["format"].is_string()) ? d["format"].get<std::string>() : "";
            if (fmt == want_format) { out.push_back({p, d}); continue; }
            if (folder) continue;   // a folder holds other files too (drafts, the other kind): skip them
            if (fmt == UNSIGNED_FORMAT) refuse(exit_code::USAGE, named(p) + " is UNSIGNED: sign it on the offline computer first (zbc-cli sign-tx)");
            if (fmt == SIGNED_FORMAT) refuse(exit_code::USAGE, named(p) + " is already SIGNED: send it with zbc-cli submit");
            refuse(exit_code::USAGE, named(p) + " is not a " + want_format + " file");
        }
    }
    if (args.size() > 1) from_folder = true;
    return out;
}
inline std::string str_field(const json& d, const char* k, const std::string& file) {
    if (!d.contains(k) || !d[k].is_string()) refuse(exit_code::USAGE, file + ": no \"" + k + "\" field");
    return d[k].get<std::string>();
}
inline std::vector<uint8_t> hex_field(const json& d, const char* k, const std::string& file, size_t len = 0) {
    std::string s = lower(str_field(d, k, file));
    if (!is_hex(s)) refuse(exit_code::VERIFY_FAILED, file + ": \"" + k + "\" is not hex");
    auto b = hex_to_bytes(s);
    if (len && b.size() != len) refuse(exit_code::VERIFY_FAILED, file + ": \"" + k + "\" must be " + std::to_string(len) + " bytes");
    return b;
}

// Everything a file claims, checked against its bytes. Returns the transaction the bytes are.
struct Checked {
    std::string path;
    json doc;
    std::vector<uint8_t> bytes, genesis;
    zoobc::model::Transaction tx;
    json summary;
};
inline Checked check_unsigned(const Loaded& l, const std::string& expect_genesis) {
    Checked c; c.path = l.path; c.doc = l.doc;
    const json& d = l.doc;
    const std::string where = named(l.path);   // the online machine names the files
    if (!d.contains("signing_version") || !d["signing_version"].is_number_integer() || d["signing_version"].get<int>() != 2)
        refuse(exit_code::VERIFY_FAILED, where + ": signing_version is not 2; this signer signs chain-bound transactions only");
    c.genesis = hex_field(d, "chain_genesis", where, 32);
    if (!expect_genesis.empty() && lower(expect_genesis) != hexs(c.genesis))
        refuse(exit_code::VERIFY_FAILED, where + ": the file is for chain " + hexs(c.genesis) + ", not the chain you named (" +
                                         lower(expect_genesis) + "); not signing");
    // The file comes from the online machine, which this signer does not trust: a chain these tools do not know (built
    // in, or added by ZBC_KNOWN_CHAINS on this computer) is signed for only when this run names it with --genesis, and
    // --yes never stands in for that.
    if (expect_genesis.empty() && known_chain_name(hexs(c.genesis)).empty())
        refuse(exit_code::VERIFY_FAILED, where + ": the file is for chain " + hexs(c.genesis) + ", which these tools do not know (" +
                                         known_chain_list() + "); to sign for it, name it: --genesis " + hexs(c.genesis));
    c.bytes = hex_field(d, "unsigned_tx_hex", where);
    try { c.tx = parse_exact(c.bytes); }
    catch (const Refusal& r) { refuse(r.code, where + ": " + r.what()); }
    if (!d.contains("tx_type") || !d["tx_type"].is_number_integer() || d["tx_type"].get<uint32_t>() != static_cast<uint32_t>(c.tx.transaction_type))
        refuse(exit_code::VERIFY_FAILED, where + ": tx_type does not match the bytes (they are " + type_name(static_cast<uint32_t>(c.tx.transaction_type)) + ")");
    if (lower(str_field(d, "sender_account_address", where)) != hexs(c.tx.sender_account_address))
        refuse(exit_code::VERIFY_FAILED, where + ": sender_account_address does not match the bytes");
    if (hex_field(d, "digest", where, 32) != digest_for(c.bytes, c.genesis))
        refuse(exit_code::VERIFY_FAILED, where + ": the digest does not match the bytes and the chain (tampered file?); not signing");
    c.summary = summarize(c.tx);
    if (!d.contains("summary") || d["summary"] != c.summary)
        refuse(exit_code::VERIFY_FAILED, where + ": the summary in the file does not match what the bytes say (tampered file?); not signing.\n"
                                         "  the bytes say: " + c.summary.dump());
    return c;
}

// The wallet update notice (zbc-anchor --announce-wallet): a SetupAccountDataset of wallet.release whose value
// is {"version","url","sha256","published","sig":""}. The empty sig is the signer's to fill: Ed25519 by this
// same key over "ZBC-UPDATE-NOTICE-v1|<version>|<sha256>|<url>|<published>" (scripts/mac/zbc-anchor).
struct Notice { bool present = false; std::string value, canon; };
inline Notice wallet_notice(const zoobc::model::Transaction& tx) {
    Notice n;
    if (static_cast<uint32_t>(tx.transaction_type) != 3) return n;
    auto body = TU::ParseSetupAccountDatasetBodyBytes(tx.transaction_body_bytes);
    if (body.IsErr() || body.Value().property != WALLET_NOTICE_PROPERTY) return n;
    json v = json::parse(body.Value().value, nullptr, false);
    if (!v.is_object() || !v.contains("sig") || v["sig"] != "") return n;
    if (!v.contains("published") || !v["published"].is_number_integer()) return n;
    const std::string& val = body.Value().value;
    const std::string hole = "\"sig\":\"\"";
    if (val.find(hole) == std::string::npos || val.find(hole) != val.rfind(hole)) return n;
    n.present = true;
    n.value = val;
    n.canon = std::string(WALLET_NOTICE_TAG) + "|" + v.value("version", "") + "|" + lower(v.value("sha256", "")) + "|" +
              v.value("url", "") + "|" + v["published"].dump();
    return n;
}
inline std::vector<uint8_t> fill_wallet_notice(zoobc::model::Transaction tx, const Notice& n, const zoobc::crypto::KeyPair& kp) {
    auto sig = Signature::Sign(std::vector<uint8_t>(n.canon.begin(), n.canon.end()), kp.private_key);
    if (sig.IsErr()) refuse(exit_code::INTERNAL, "cannot sign the wallet notice: " + sig.GetError().ToString());
    std::string value = n.value;
    const std::string hole = "\"sig\":\"\"";
    value.replace(value.find(hole), hole.size(), "\"sig\":\"" + hexs(sig.Value()) + "\"");
    tx.transaction_body_bytes = TU::GetSetupAccountDatasetBodyBytes(WALLET_NOTICE_PROPERTY, value);
    tx.transaction_body_length = static_cast<uint32_t>(tx.transaction_body_bytes.size());
    auto b = TU::GetTransactionBytes(tx, false);
    if (b.IsErr()) refuse(exit_code::INTERNAL, "cannot rebuild the notice transaction: " + b.GetError().ToString());
    return b.Value();
}

// ---------------------------------------------------------------------------------------------------------------
// The key and the answer: never in argv. ZBC_KEY, else typed without echo at a terminal, else the first line of
// stdin (a script pipes "<key>\ny\n"); the answer is the next line.
// ---------------------------------------------------------------------------------------------------------------
inline std::string read_line_stdin() { std::string s; if (!std::getline(std::cin, s)) return ""; if (!s.empty() && s.back() == '\r') s.pop_back(); return s; }
inline std::string read_key(const std::string& prompt) {
    if (const char* k = std::getenv("ZBC_KEY"); k && *k) return k;
    std::string s;
#ifndef _WIN32
    if (is_stdin_terminal()) {
        std::cerr << prompt << std::flush;
        termios old{}; tcgetattr(STDIN_FILENO, &old);
        termios quiet = old; quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO);
        tcsetattr(STDIN_FILENO, TCSANOW, &quiet);
        s = read_line_stdin();
        tcsetattr(STDIN_FILENO, TCSANOW, &old);
        std::cerr << std::endl;
        return s;
    }
#endif
    std::cerr << prompt << "(read from stdin)" << std::endl;
    return read_line_stdin();
}
inline zoobc::crypto::KeyPair key_pair(std::string k) {
    k.erase(0, k.find_first_not_of(" \t"));
    k.erase(k.find_last_not_of(" \t\r\n") + 1);
    if (k.rfind("0x", 0) == 0) k = k.substr(2);
    if (k.size() != 64 || !is_hex(k)) refuse(exit_code::USAGE, "the key must be 64 hex characters (a 32-byte seed); nothing was signed");
    auto kp = derive_zbc_keypair(k);
    if (kp.IsErr()) refuse(exit_code::USAGE, kp.GetError().ToString());
    return kp.Value();
}

inline void print_summary(std::ostream& o, const json& s, const std::string& indent) {
    auto line = [&](const std::string& k, const std::string& v) {
        o << indent << k << std::string(k.size() < 18 ? 18 - k.size() : 1, ' ') << shown(v) << "\n";
    };
    const char* order[] = {"transaction", "sender", "recipient", "fee", "survival", "timestamp", "valid_until", "message", "message_hex"};
    for (const char* k : order)
        if (s.contains(k)) line(k, s[k].is_string() ? s[k].get<std::string>() : s[k].dump());
    if (s.contains("escrow")) for (auto& [k, v] : s["escrow"].items()) line("escrow " + k, v.is_string() ? v.get<std::string>() : v.dump());
    if (s.contains("body")) for (auto& [k, v] : s["body"].items()) {
        if (v.is_array()) { line(k, std::to_string(v.size()) + " item(s)"); for (const auto& e : v) o << indent << "  - " << shown(e.dump(-1, ' ', false, json::error_handler_t::replace)) << "\n"; }
        else line(k, v.is_string() ? v.get<std::string>() : v.dump());
    }
}

inline std::string signed_name(const std::string& path) {
    namespace fs = std::filesystem;
    const fs::path p(path);
    std::string f = p.filename().string();
    f = (f.rfind("UNSIGNED-", 0) == 0) ? "SIGNED-" + f.substr(9) : "SIGNED-" + f;
    return (p.parent_path() / f).string();
}

inline void sign_tx_usage(std::ostream& o) {
    o << "zbc-cli sign-tx <UNSIGNED file|folder>... [--yes] [--genesis <64 hex>]\n"
         "  Air-gap signing, on the OFFLINE computer. Reads UNSIGNED files (zbc-unsigned-v1, written by\n"
         "  `zbc-cli <command> ... --unsigned --from <account>` or zbc-anchor --export-unsigned), decodes each\n"
         "  transaction from its bytes, refuses a file whose summary, digest, chain or sender does not match\n"
         "  them, shows what will be signed, asks \"sign? [y/N]\", and writes the SIGNED file (zbc-signed-v1).\n"
         "  One file: the SIGNED JSON on stdout. Several files or a folder: SIGNED-<name> beside each\n"
         "  (UNSIGNED-x.json -> SIGNED-x.json); files another key must sign are left alone.\n"
         "  The key: ZBC_KEY, else typed without echo (never an argument). A script pipes \"<key>\\ny\\n\".\n"
         "  --yes            sign without asking (after reviewing the summary another way)\n"
         "  --genesis <hex>  refuse any file that is not for this chain; a chain these tools do not know (built in,\n"
         "                   or in ZBC_KNOWN_CHAINS) is signed for only when named here, never by --yes alone\n"
         "  --sign-undecoded <type>  sign a transaction of this type number although this signer cannot show its\n"
         "                   body (only its hex): without it such a file is refused, and never under --yes\n"
         "  Exit codes: 0 signed, 2 usage / not signed, 10 refused (tampered file, wrong key, wrong chain).\n";
}

inline int sign_tx_command(int argc, char** argv) {
    std::vector<std::string> args; bool yes = false; std::string expect_genesis;
    std::set<uint32_t> undecoded_ok;   // types the signer may sign without showing their body, named for this run
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        if (a == "--help" || a == "-h") { sign_tx_usage(std::cout); return exit_code::OK; }
        if (a == "--yes" || a == "-y") { yes = true; continue; }
        if (a == "--offline") continue;   // sign-tx never connects: it signs files on the offline computer
        if (a == "--sign-undecoded") {
            if (i + 1 >= argc) { std::cerr << "Error: --sign-undecoded requires a transaction type number\n"; return exit_code::USAGE; }
            try { undecoded_ok.insert(static_cast<uint32_t>(parse_whole_u64(argv[++i], "--sign-undecoded", UINT32_MAX))); }
            catch (const std::exception& e) { std::cerr << "Error: " << said(e.what()) << "\n"; return exit_code::USAGE; }
            continue;
        }
        if (a == "--genesis") {
            if (i + 1 >= argc) { std::cerr << "Error: --genesis requires a value\n"; return exit_code::USAGE; }
            expect_genesis = argv[++i];
            if (!is_hex(expect_genesis) || expect_genesis.size() != 64) { std::cerr << "Error: --genesis must be 64 hex characters\n"; return exit_code::USAGE; }
            continue;
        }
        if (a.size() > 1 && a[0] == '-') { std::cerr << "Error: unknown option " << said(a) << " (the key is never an argument: set ZBC_KEY or type it when asked)\n"; return exit_code::USAGE; }
        args.push_back(a);
    }
    if (args.empty()) { sign_tx_usage(std::cerr); return exit_code::USAGE; }
    try {
        bool many = false;
        auto files = load_files(args, UNSIGNED_FORMAT, many);
        if (files.empty()) refuse(exit_code::USAGE, "no UNSIGNED files (format zbc-unsigned-v1) in " + args[0]);
        std::vector<Checked> txs;
        for (const auto& f : files) txs.push_back(check_unsigned(f, expect_genesis));
        // What the signer cannot show it does not sign: a body it cannot decode (a type it does not read, or bytes
        // that do not read as the type) is shown as hex only, and the file passed every check because its summary
        // said exactly that. Such a file is signed only when this run names its type, and never with --yes.
        for (const auto& c : txs) {
            if (!c.summary.contains("body") || !c.summary["body"].contains("not_decoded")) continue;
            const uint32_t type = static_cast<uint32_t>(c.tx.transaction_type);
            if (yes || !undecoded_ok.count(type))
                refuse(exit_code::USAGE, named(std::filesystem::path(c.path).filename().string()) + ": this signer cannot show the body of " +
                                         type_name(type) + " (" + c.summary["body"]["not_decoded"].get<std::string>() + "); nothing was signed. "
                                         "Check its body another way, then run again without --yes and with --sign-undecoded " + std::to_string(type) + ".");
        }

        std::ostream& o = std::cerr;
        o << "Air-gap signing: " << txs.size() << " transaction(s)\n";
        for (size_t i = 0; i < txs.size(); ++i) {
            const auto& c = txs[i];
            o << "\n[" << (i + 1) << "] " << shown(std::filesystem::path(c.path).filename().string()) << "\n";
            const std::string chain = known_chain_name(hexs(c.genesis));
            o << "    chain genesis     " << hexs(c.genesis) << (chain.empty() ? std::string("  (a chain these tools do not know)") : "  (" + chain + ")") << "\n";
            print_summary(o, c.summary, "    ");
            if (wallet_notice(c.tx).present)
                o << "    + the wallet update notice in this value is signed too, by this key: its empty \"sig\" gets\n"
                     "      Ed25519 over \"" << shown(wallet_notice(c.tx).canon) << "\"\n";
            if (c.doc.contains("note") && c.doc["note"].is_string() && !c.doc["note"].get<std::string>().empty())
                o << "    note (from the online machine, NOT checked): " << shown(c.doc["note"].get<std::string>()) << "\n";
            const int64_t now = static_cast<int64_t>(std::time(nullptr));
            if (c.tx.timestamp + expiry_window(c.tx) < now)
                o << "    !! by this computer's clock (" << utc(now) << ") it is already past valid_until: the chain will refuse it\n";
        }
        o << "\n";
        const auto kp = key_pair(read_key("key (64 hex, not shown): "));
        std::vector<uint8_t> me = {0, 0, 0, 0}; me.insert(me.end(), kp.public_key.begin(), kp.public_key.end());
        const std::string me_zbc = zoobc::crypto::ZoobcAddress::Encode(kp.public_key, "ZBC");
        std::vector<const Checked*> mine;
        for (const auto& c : txs) {
            if (c.tx.sender_account_address == me) mine.push_back(&c);
            else o << "  " << shown(std::filesystem::path(c.path).filename().string()) << ": not this key's (its sender is "
                   << account(c.tx.sender_account_address) << "); left alone\n";
        }
        if (mine.empty())
            refuse(exit_code::VERIFY_FAILED, "WRONG KEY: this key is " + me_zbc + ", and no file here is that account's to sign; nothing was signed");
        o << "Signing " << mine.size() << " transaction(s) as " << me_zbc << ". sign? [y/N] " << std::flush;
        if (!yes) {
            std::string ans = lower(read_line_stdin());
            ans.erase(0, ans.find_first_not_of(" \t"));
            ans.erase(ans.find_last_not_of(" \t") + 1);
            if (ans != "y" && ans != "yes") { o << "\nnot signed\n"; return exit_code::USAGE; }
        } else o << "y (--yes)\n";

        json written = json::array();
        for (const auto* c : mine) {
            std::vector<uint8_t> bytes = c->bytes;
            zoobc::model::Transaction tx = c->tx;
            if (auto n = wallet_notice(tx); n.present) { bytes = fill_wallet_notice(tx, n, kp); tx = parse_exact(bytes); }
            const auto digest = digest_for(bytes, c->genesis);
            auto sig = Signature::Sign(digest, kp.private_key);
            if (sig.IsErr()) refuse(exit_code::INTERNAL, "signing failed: " + sig.GetError().ToString());
            std::vector<uint8_t> full(bytes); full.insert(full.end(), sig.Value().begin(), sig.Value().end());
            auto h = zoobc::crypto::Hash::SHA3_256(full);
            json d = c->doc;
            d["format"] = SIGNED_FORMAT;
            d["unsigned_tx_hex"] = hexs(bytes);
            d["digest"] = hexs(digest);
            d["summary"] = summarize(tx);
            d["signature"] = hexs(sig.Value());
            d["transaction_hash"] = h.IsOk() ? hexs(h.Value()) : std::string();
            d["transaction_bytes"] = hexs(full);
            d["payload"] = payload_of(tx, sig.Value());
            d["signed"] = utc_iso(static_cast<int64_t>(std::time(nullptr)));
            if (!many) { std::cout << d.dump(2) << std::endl; o << "signed\n"; return exit_code::OK; }
            const std::string out = signed_name(c->path);
            if (!zoobc::WriteFileWhole(out, d.dump(2) + "\n", true)) refuse(exit_code::INTERNAL, "cannot write " + out);
            o << "  signed: " << shown(out) << "\n";
            written.push_back(out);
        }
        std::cout << json{{"success", true}, {"signed", written}, {"signer", me_zbc}}.dump(2, ' ', false, json::error_handler_t::replace) << std::endl;
        return exit_code::OK;
    } catch (const Refusal& r) {
        std::cerr << "REFUSED: " << said(r.what()) << std::endl;
        return r.code;
    } catch (const std::exception& e) {
        std::cerr << "Error: " << said(e.what()) << std::endl;
        return exit_code::INTERNAL;
    }
}

// ---------------------------------------------------------------------------------------------------------------
// submit: every file checked first (its signature against its bytes, its chain against the node's), then posted
// in name order; the first refusal stops the run.
// ---------------------------------------------------------------------------------------------------------------
inline void submit_usage(std::ostream& o) {
    o << "zbc-cli submit <SIGNED file|folder>... [--api URL] [--wait] [--wait-seconds N] [--timeout S]\n"
         "  Air-gap signing, on the ONLINE machine: sends SIGNED files (zbc-signed-v1, from zbc-cli sign-tx) in\n"
         "  file-name order. Before anything is sent, each signature is checked against its bytes and each file's\n"
         "  chain against the node's. The first refusal stops the run.\n"
         "  --wait            send the next file only once the previous one is in a block (a block carries one\n"
         "                    transaction per account), and print its height\n"
         "  --wait-seconds N  how long to wait for each block (default 180)\n"
         "  --api URL         the node or gateway (default ZBC_API, else http://localhost:8080)\n"
         "  Output: one JSON object on stdout ({\"results\": [...]}), progress on stderr.\n"
         "  Exit codes: 0 sent, 2 usage, 3 node unreachable, 4-7 the node refused (as for every command),\n"
         "  8 not in a block in time, 10 a file that does not verify or is for another chain.\n";
}

struct NodeGet { int status = 0; json body; };
inline NodeGet node_get(const std::string& api, const std::string& path) {
    NodeGet g;
    try {
        const ApiTarget t = parse_api_url(api);
        auto res = with_api_client(t, [&](auto& c) { return c.Get((t.path_prefix + path).c_str()); });
        if (!res) return g;
        g.status = res->status;
        g.body = json::parse(res->body, nullptr, false);
    } catch (...) {}
    return g;
}

inline int submit_command(int argc, char** argv) {
    std::vector<std::string> args; bool wait = false; int wait_seconds = 180;
    std::string api = "http://localhost:8080";
    if (const char* e = std::getenv("ZBC_API"); e && *e) api = e;
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i];
        auto value = [&](const char* what) -> std::string {
            if (i + 1 >= argc) throw Refusal(exit_code::USAGE, std::string(what) + " requires a value");
            return argv[++i];
        };
        try {
            if (a == "--help" || a == "-h") { submit_usage(std::cout); return exit_code::OK; }
            else if (a == "--wait") wait = true;
            else if (a == "--offline")
                throw Refusal(exit_code::USAGE, "submit sends SIGNED files to a node, so it does not run --offline: run it without "
                                                "--offline (the files are signed offline by sign-tx)");
            else if (a == "--api") api = value("--api");
            else if (a == "--wait-seconds") wait_seconds = static_cast<int>(parse_whole_u64(value("--wait-seconds"), "--wait-seconds", 86400));
            else if (a == "--timeout" || a == "--timeout-seconds") {
                http_timeout_seconds() = static_cast<int>(parse_whole_u64(value("--timeout"), "--timeout", HTTP_TIMEOUT_MOST));
                if (http_timeout_seconds() <= 0) throw Refusal(exit_code::USAGE, "--timeout must be > 0");
            }
            else if (a.size() > 1 && a[0] == '-') throw Refusal(exit_code::USAGE, "unknown option " + a);
            else args.push_back(a);
        } catch (const Refusal& r) { std::cerr << "Error: " << said(r.what()) << "\n"; return r.code; }
        catch (const std::exception& e) { std::cerr << "Error: " << said(e.what()) << "\n"; return exit_code::USAGE; }
    }
    if (args.empty()) { submit_usage(std::cerr); return exit_code::USAGE; }
    if (const std::string why = api_that_may_be_a_key(api); !why.empty()) { std::cerr << "Error: " << why << "\n"; return exit_code::USAGE; }
    json results = json::array();
    auto finish = [&](int code, const std::string& err) {
        json out = {{"success", code == exit_code::OK}, {"api", without_typed_keys(api)}, {"results", results}};
        if (code != exit_code::OK) { out["exit_code"] = code; out["error_class"] = exit_code::name(code); out["error"] = without_typed_keys(err); }
        std::cout << out.dump(2, ' ', false, json::error_handler_t::replace) << std::endl;
        return code;
    };
    struct Ready { std::string path; json payload; std::string hash, label; std::vector<uint8_t> genesis; };
    std::vector<Ready> todo;
    try {
        bool many = false;
        auto files = load_files(args, SIGNED_FORMAT, many);
        if (files.empty()) refuse(exit_code::USAGE, "no SIGNED files (format zbc-signed-v1) in " + args[0]);
        for (const auto& l : files) {
            const json& d = l.doc;
            Ready r; r.path = l.path;
            const std::string where = named(l.path);
            r.genesis = hex_field(d, "chain_genesis", where, 32);
            const auto bytes = hex_field(d, "unsigned_tx_hex", where);
            const auto sig = hex_field(d, "signature", where, 64);
            zoobc::model::Transaction tx;
            try { tx = parse_exact(bytes); } catch (const Refusal& e) { refuse(e.code, where + ": " + e.what()); }
            const auto& s = tx.sender_account_address;
            if (s.size() != 36 || s[0] || s[1] || s[2] || s[3]) refuse(exit_code::VERIFY_FAILED, where + ": not a ZBC_ sender; not sent");
            auto v = Signature::Verify(digest_for(bytes, r.genesis), sig, std::vector<uint8_t>(s.begin() + 4, s.end()));
            if (v.IsErr() || !v.Value()) refuse(exit_code::VERIFY_FAILED, where + ": the signature does not verify against the bytes; not sent");
            if (!d.contains("payload") || d["payload"] != payload_of(tx, sig))
                refuse(exit_code::VERIFY_FAILED, where + ": the payload is not the signed transaction; not sent");
            std::vector<uint8_t> full(bytes); full.insert(full.end(), sig.begin(), sig.end());
            auto h = zoobc::crypto::Hash::SHA3_256(full);
            r.hash = h.IsOk() ? hexs(h.Value()) : "";
            r.payload = d["payload"];
            const json sm = summarize(tx);
            r.label = sm["transaction"].get<std::string>() + " from " + sm["sender"].get<std::string>();
            todo.push_back(r);
        }
        const auto info = node_get(api, "/api/v1/node/info");
        if (info.status != 200 || !info.body.is_object())
            refuse(exit_code::UNREACHABLE, "cannot read " + api + "/api/v1/node/info to learn the node's chain; nothing was sent");
        const std::string node_gen = lower(info.body.value("genesis_hash", std::string()));
        for (const auto& r : todo)
            if (hexs(r.genesis) != node_gen)
                refuse(exit_code::VERIFY_FAILED, named(r.path) + " is for chain " + hexs(r.genesis) + ", the node at " + api +
                                                 " serves " + (node_gen.empty() ? std::string("an unknown chain") : shown(node_gen)) + "; nothing was sent");
    } catch (const Refusal& r) {
        std::cerr << "REFUSED: " << said(r.what()) << std::endl;
        return finish(r.code, r.what());
    }

    for (size_t i = 0; i < todo.size(); ++i) {
        const auto& r = todo[i];
        std::cerr << "[" << (i + 1) << "/" << todo.size() << "] " << shown(std::filesystem::path(r.path).filename().string())
                  << ": " << r.label << "\n";
        auto sr = submit_transaction(api, r.payload.dump());
        if (sr.ok && !answer_names(sr, r.hash)) sr.ok = false;
        json row = {{"file", r.path}, {"transaction_hash", r.hash}};
        // A file whose outcome is unknown (a timeout after sending, a 5xx, an answer that does not name it) may be in
        // the node: running submit again with the same file is safe (the same bytes, one hash).
        const std::string outcome = sr.ok ? "accepted" : post_outcome(sr);
        if (!sr.ok && sr.http_code == 0) {
            const int code = classify_transport_error(sr.transport_error);
            row["status"] = outcome == "not_sent" ? "not sent" : "unknown (check /status)"; results.push_back(row);
            std::cerr << "  cannot reach " << shown(without_typed_keys(api)) << ": " << shown(without_typed_keys(sr.response_body)) << "\n";
            return finish(code, "cannot reach " + api + ": " + sr.response_body);
        }
        if (!sr.ok) {
            const PostVerdict verdict = judge_post(sr, api);   // the one reading: only a node's own words refuse
            const int code = verdict.code;
            const std::string text = without_typed_keys(verdict.error);
            row["status"] = outcome == "refused" ? "refused" : outcome == "unknown" ? "unknown (check /status)" : "not sent";
            row["http_code"] = sr.http_code; row["error"] = text; results.push_back(row);
            std::cerr << "  " << (outcome == "refused" ? "REFUSED by the node" : outcome == "not_sent" ? "NOT SENT" : "NOT CONFIRMED") << " (HTTP "
                      << sr.http_code << "): " << shown(text) << (outcome == "unknown" ? "\n  it may have reached a node: check /api/v1/transactions/" +
                                                                                       r.hash + "/status or submit this file again" : "")
                      << "\n  nothing after it was sent\n";
            return finish(code, text);
        }
        row["status"] = "accepted";
        std::cerr << "  accepted: " << r.hash << "\n";
        if (wait) {
            bool in_block = false; int64_t height = -1; std::string why;
            const auto start = std::time(nullptr);
            while (std::time(nullptr) - start < wait_seconds) {
                std::this_thread::sleep_for(std::chrono::seconds(2));
                auto g = node_get(api, "/api/v1/transactions/" + r.hash + "/status");
                if (!g.body.is_object()) continue;
                const std::string st = g.body.value("status", std::string());
                if (st == "confirmed") { in_block = true; height = g.body.value("block_height", int64_t{-1}); break; }
                if (st == "rejected") { why = g.body.value("reason", g.body.value("description", std::string("rejected"))); break; }
            }
            row["in_block"] = in_block;
            if (in_block) { row["block_height"] = height; std::cerr << "  in block " << height << "\n"; }
            results.push_back(row);
            if (!in_block) {
                const std::string err = why.empty() ? "not in a block after " + std::to_string(wait_seconds) + " s; nothing after it was sent"
                                                    : "the node dropped it: " + why + "; nothing after it was sent";
                std::cerr << "  " << shown(without_typed_keys(err)) << "\n";
                return finish(why.empty() ? exit_code::TIMEOUT : exit_code::REJECTED, err);
            }
        } else {
            results.push_back(row);
        }
    }
    return finish(exit_code::OK, "");
}

}  // namespace airgap

#endif  // ZOOBC_TOOLS_AIRGAP_H
