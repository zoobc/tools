// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#ifndef ZOOBC_TOOLS_TX_COMMON_H
#define ZOOBC_TOOLS_TX_COMMON_H

// Shared header-only library for ZooBC transaction CLI tools.
// Extracts all duplicated boilerplate from transfer.cpp, register-node.cpp, etc.

#include <stdexcept>
#include <utility>
#include <cstdlib>
#include <iostream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <cstring>
#include <ctime>
#include <algorithm>
#include <cctype>
#include <optional>
#include <set>
#include <functional>
#include <map>
#include <sodium.h>
#ifndef _WIN32
#include <termios.h>
#include <unistd.h>
#endif
#include "zoobc/common/http_lib.h"
#include "zoobc/tools/post_outcome.h"
#include "zoobc/common/no_core_dump.h"
#include "zoobc/crypto/signature.h"
#include "zoobc/crypto/address_decode.h"
#include "zoobc/crypto/hash.h"
#include "zoobc/crypto/message_encryption.h"
#include "zoobc/crypto/slip10.h"
#include "zoobc/crypto/quantum_account.h"
#include "zoobc/crypto/node_key_text.h"
#include "zoobc/model/node_account.h"
#include "zoobc/transaction/batch_rules.h"
#include "zoobc/transaction/node_ownership.h"
#include "zoobc/crypto/ethereum_signature.h"
#include "zoobc/crypto/bitcoin_signature.h"
#include "zoobc/common/types.h"
#include "account_signers.h"   // zbcsign: every signing account type
#include "zoobc/util/transaction_util.h"
#include "zoobc/transaction/protocol_event_ids.h"
#include "zoobc/transaction/fee_free_attestation.h"
#include "zoobc/transaction/bridge_set_state.h"
#include "zoobc/tools/node_url.h"
#include "zoobc/tools/typed_keys.h"
#include "zoobc/transaction/escrow_kinds.h"
#include "nlohmann/json.hpp"
#if __has_include("network_kinds.h")
#include "network_kinds.h"   // config/network-kinds.txt: <network> <chain_id> <kind>
#endif
#if __has_include("known_chains.h")
#include "known_chains.h"
#endif

namespace txc {

using json = nlohmann::json;
using TransactionUtil = zoobc::util::TransactionUtil;
using Signature = zoobc::crypto::Signature;
namespace AccountAddressSize = zoobc::crypto::AccountAddressSize;

// ============================================================================
// Byte utilities
// ============================================================================

// Hex digits two by two, nothing else: an odd length or any other character is refused (std::invalid_argument),
// never read as some other byte ("5g" was 0x05, "0x" was 0x00, " 5" was 0x05).
inline bool is_hex_string(const std::string& hex) {
    if (hex.size() % 2) return false;
    for (unsigned char c : hex) if (!std::isxdigit(c)) return false;
    return true;
}
inline std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
    if (!is_hex_string(hex)) throw std::invalid_argument("not hex (pairs of 0-9 a-f): a value of " + std::to_string(hex.size()) + " characters");
    std::vector<uint8_t> bytes;
    bytes.reserve(hex.length() / 2);
    auto nib = [](char c) { return static_cast<uint8_t>(std::isdigit(static_cast<unsigned char>(c)) ? c - '0' : (std::tolower(static_cast<unsigned char>(c)) - 'a' + 10)); };
    for (size_t i = 0; i + 1 < hex.length(); i += 2) bytes.push_back(static_cast<uint8_t>((nib(hex[i]) << 4) | nib(hex[i + 1])));
    return bytes;
}

inline std::string bytes_to_hex(const std::vector<uint8_t>& bytes) {
    std::stringstream ss;
    for (uint8_t b : bytes) {
        ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    }
    return ss.str();
}

// A private key typed by hand: 64 hex characters, an optional 0x in front. With ZBC_KEY set, such a first
// argument is never shifted into the field after it (security review 2026-11-07, H-2).
// Any 64 characters count, hex or not: a seed typed with one slip ('O' for '0') is still a seed and must never be
// shifted into the recipient field and published.
inline bool looks_like_typed_key(const std::string& s) {
    const size_t start = (s.size() >= 2 && s[0] == '0' && (s[1] == 'x' || s[1] == 'X')) ? 2 : 0;
    return s.size() - start == 64 || s.size() - start == 128;   // 128: a Cardano extended key (--ada)
}

// What was typed for this run and may be a key is never repeated by an error (zoobc/tools/typed_keys.h: the two limits,
// and what counts as typed). Every error passes emit_error_json or emit_error_verbose, so the sentences that quote what
// they refuse need not know this.
using zoobc::tools::note_typed;
using zoobc::tools::without_typed_keys;

// ============================================================================
// Text from outside on a terminal (security review 2026-11-07, H-1)
// ============================================================================
// A terminal interprets ESC, CSI and the other control bytes: a note, a file name or a message carrying
// "\e[5A" redraws the lines above it (the recipient, the amount) before the signer answers. Every string that
// a file, a package or a node supplied reaches the terminal through one of these.

// Printable ASCII (0x20-0x7E) only: nothing a terminal interprets.
inline bool printable_ascii(const std::string& s) {
    for (unsigned char c : s) if (c < 0x20 || c > 0x7e) return false;
    return true;
}
// Plain text: printable ASCII and at most 512 bytes (the air-gap signer's printable()).
inline bool plain_text(const std::string& s) { return s.size() <= 512 && printable_ascii(s); }

// Every byte outside printable ASCII as \xHH and a backslash as "\\"; with keep_lines, \n and \t stay (for a
// message the tool composed around such a string).
inline std::string escape_text(const std::string& s, bool keep_lines = false) {
    static const char* hx = "0123456789abcdef";
    std::string o;
    o.reserve(s.size());
    for (unsigned char c : s) {
        if (keep_lines && (c == '\n' || c == '\t')) o += static_cast<char>(c);
        else if (c == '\\' && !keep_lines) o += "\\\\";
        else if (c >= 0x20 && c <= 0x7e) o += static_cast<char>(c);
        else { o += "\\x"; o += hx[c >> 4]; o += hx[c & 15]; }
    }
    return o;
}

// One field from outside, shown on a line: as it is when printable ASCII; otherwise marked and escaped (the
// first 256 bytes), so the signer sees that it carries something other than text, and what.
inline std::string shown(const std::string& s) {
    if (printable_ascii(s)) return s;
    const bool cut = s.size() > 256;
    return "[not plain text: " + std::to_string(s.size()) + " bytes, shown escaped] \"" +
           escape_text(cut ? s.substr(0, 256) : s) + (cut ? "\"..." : "\"");
}

// ============================================================================
// Exit codes (2026-09-15)
// ============================================================================
// Every tool used to exit 1 for every failure, so a caller running us as a child process had to
// parse the error text to learn whether the node was down, the arguments were wrong or the chain
// said no. These codes are the contract: stable numbers, one meaning each. The same code is also
// written into the JSON error as "exit_code" with a short "error_class" name.
namespace exit_code {
constexpr int OK = 0;
constexpr int INTERNAL = 1;              // anything not classified below (signing, hashing, bugs)
constexpr int USAGE = 2;                 // bad or missing arguments, bad address, bad option
constexpr int UNREACHABLE = 3;           // node not reachable, connection refused, DNS, TLS
constexpr int INSUFFICIENT_BALANCE = 4;  // node: sender cannot pay (fee, or account unknown)
constexpr int FEE_TOO_LOW = 5;           // node: declared fee below the enforced minimum
constexpr int REJECTED = 6;              // node: any other validation rejection (HTTP 4xx)
constexpr int NOT_FOUND = 7;             // node: unknown transaction / escrow / token
constexpr int TIMEOUT = 8;               // node did not answer within --timeout
constexpr int NODE_BUSY = 9;             // node: 503 emergency mode / backpressure / 5xx
constexpr int VERIFY_FAILED = 10;        // verify-message: signature does not verify
// 11 is zbc-replay's own (incomplete).
constexpr int UNCONFIRMED = 12;          // prove-tx: the proof's bytes are consistent, but no node confirmed its root
inline const char* name(int c) {
    switch (c) {
        case OK: return "ok";
        case USAGE: return "usage";
        case UNREACHABLE: return "node_unreachable";
        case INSUFFICIENT_BALANCE: return "insufficient_balance";
        case FEE_TOO_LOW: return "fee_too_low";
        case REJECTED: return "rejected";
        case NOT_FOUND: return "not_found";
        case TIMEOUT: return "timeout";
        case NODE_BUSY: return "node_busy";
        case VERIFY_FAILED: return "verify_failed";
        case UNCONFIRMED: return "unconfirmed";
        default: return "internal";
    }
}
}  // namespace exit_code

// The code the NEXT emitted JSON error carries (consumed by emit_error_json), and the code the
// last classified failure had (for callers that only see a bool). Kept as process-wide state so the
// sixty existing `emit_error(msg); return 1;` sites keep compiling while the classified sites use
// `return fail(emit_error, code, msg);`.
inline int& pending_exit_code() { static int c = 0; return c; }
inline int& last_exit_code() { static int c = exit_code::INTERNAL; return c; }
inline int fail(const std::function<void(const std::string&)>& emit, int code, const std::string& msg) {
    pending_exit_code() = code;
    last_exit_code() = code;
    emit(msg);
    return code;
}

// Classify a node rejection from its HTTP status and error text. The node's error strings are the
// only signal it gives; the substrings below are the ones TransactionValidator / the staging pool
// actually emit (checked 2026-09-15). Unknown text stays REJECTED, never a "softer" class.
inline int classify_node_error(int http_code, const std::string& text) {
    if (http_code == 0) return exit_code::UNREACHABLE;
    if (http_code == 503 || http_code >= 500) return exit_code::NODE_BUSY;
    std::string t = text;
    std::transform(t.begin(), t.end(), t.begin(), [](unsigned char c) { return std::tolower(c); });
    if (t.find("fee too low") != std::string::npos) return exit_code::FEE_TOO_LOW;
    if (t.find("insufficient balance") != std::string::npos ||
        t.find("insufficient spendable") != std::string::npos ||
        t.find("account does not exist") != std::string::npos) return exit_code::INSUFFICIENT_BALANCE;
    if (t.find("not found") != std::string::npos ||
        t.find("unknown token") != std::string::npos ||
        t.find("unknown or expired token") != std::string::npos ||
        t.find("unknown app") != std::string::npos) return exit_code::NOT_FOUND;
    return exit_code::REJECTED;
}

// Transport failures: the difference between "no answer in time" and "nobody there" is the
// difference between retrying later and fixing the URL, so they get separate codes.
inline int classify_transport_error(httplib::Error e) {
    switch (e) {
        case httplib::Error::ConnectionTimeout:
        case httplib::Error::Read:
        case httplib::Error::Write:
            return exit_code::TIMEOUT;
        default:
            return exit_code::UNREACHABLE;
    }
}

// --timeout / --timeout-seconds / ZBC_TIMEOUT: one bound for connect, read and write of every HTTP
// call the tool makes (a transaction command makes two: node/info, then the POST).
constexpr int HTTP_TIMEOUT_MOST = 86400;
// The bound while no --timeout is typed: ZBC_TIMEOUT when it is a whole number of seconds from 1 to 86400 (digits and nothing
// else; any other text is not used), else 20. What is typed is written over it, a 20 too.
inline int default_http_timeout() {
    int t = 0;
    for (const char* p = std::getenv("ZBC_TIMEOUT"); p && *p; ++p) {
        if (*p < '0' || *p > '9') return 20;
        t = std::min(t * 10 + (*p - '0'), HTTP_TIMEOUT_MOST + 1);
    }
    return t >= 1 && t <= HTTP_TIMEOUT_MOST ? t : 20;
}
inline int& http_timeout_seconds() { static int t = default_http_timeout(); return t; }

// ============================================================================
// Message signing (sign-message / verify-message, 2026-09-15)
// ============================================================================
// The chain has no message-signing standard, so this defines one for the tools:
//     digest    = SHA3-256("ZBC-MSG" ‖ message_bytes)
//     signature = Ed25519.sign(seed, digest)                      (64 bytes)
// Domain-separated from every other signature the key makes: a transaction signs
// SHA3-256("ZBC-TX" ‖ genesis ‖ bytes) (v2) or SHA3-256(bytes) of a serialized transaction whose
// first four bytes are a small type number (v1); proof-of-ownership and multisig participants sign
// other shapes. A message can therefore never double as a transaction signature and vice versa.
// Hashing first also keeps the signed input a fixed 32 bytes for hardware devices that hash
// on-device (SPEC-hardware-wallet-signing §3.1 asks devices never to raw-sign caller-supplied
// 32-byte inputs; here the device computes the digest itself from tag + message).
inline const char* MESSAGE_SIGNING_TAG = "ZBC-MSG";
inline const char* MESSAGE_SIGNING_SCHEME = "ZBC-MSG-v1";
// ZBC-MSG-v2 (owner decision 2026-10-19, forum #392): the digest binds the message to one chain, the
// way transactions do since signing v2, so a message signed for devnet never verifies on testnet or
// mainnet:   digest = SHA3-256("ZBC-MSG-v2" ‖ genesis_hash(32) ‖ message_bytes).
// v1 signatures verify until MESSAGE_SIGNING_V1_SUNSET (2026-12-01T00:00:00Z) and are refused after.
inline const char* MESSAGE_SIGNING_TAG_V2 = "ZBC-MSG-v2";
inline const char* MESSAGE_SIGNING_SCHEME_V2 = "ZBC-MSG-v2";
inline const int64_t MESSAGE_SIGNING_V1_SUNSET = 1796083200;
inline zoobc::Result<std::vector<uint8_t>> message_signing_digest_v2(const std::vector<uint8_t>& message,
                                                                     const std::vector<uint8_t>& genesis_hash) {
    std::vector<uint8_t> buf(MESSAGE_SIGNING_TAG_V2, MESSAGE_SIGNING_TAG_V2 + std::strlen(MESSAGE_SIGNING_TAG_V2));
    buf.insert(buf.end(), genesis_hash.begin(), genesis_hash.end());
    buf.insert(buf.end(), message.begin(), message.end());
    return zoobc::crypto::Hash::SHA3_256(buf);
}
inline zoobc::Result<std::vector<uint8_t>> message_signing_digest(const std::vector<uint8_t>& message) {
    std::vector<uint8_t> buf(MESSAGE_SIGNING_TAG, MESSAGE_SIGNING_TAG + std::strlen(MESSAGE_SIGNING_TAG));
    buf.insert(buf.end(), message.begin(), message.end());
    return zoobc::crypto::Hash::SHA3_256(buf);
}

// ============================================================================
// Address parsing
// ============================================================================

inline bool is_formatted_address(const std::string& str) {
    std::string upper = str;
    std::transform(upper.begin(), upper.end(), upper.begin(), ::toupper);
    return (upper.find("ZBC") == 0 || upper.find("ZNK") == 0);
}

// Decode a 32-byte REGISTRY key given either a Reed-Solomon address (ZNK_ node, ZBG_ gateway,
// ZBR_ relay — the form the wallet and the installer show) or plain 64-hex.
//
// A Reed-Solomon key address is 66 chars: a 3-letter prefix + '_' + 7 underscore-separated base32
// groups. Hex is 64 chars with no '_' at index 3, so the '_' at index 3 distinguishes them
// unambiguously. ANY prefix decodes to the same 32 raw bytes — the prefix is display-only, and the
// on-chain key is the raw key either way. (Mirrors public_key_to_hex in genesis-builder.cpp, where
// accepting only ZNK_ once made ZBG_/ZBR_ genesis entries silently fail to seed.)
// A registry key (a node's, a gateway's, a relay's): its ZNK_ / ZBG_ / ZBR_ address, or exactly 64 hex characters (an
// optional 0x). Every character is checked before anything is read: a lenient reader takes a mistyped character for
// another digit ("aO" as 0x0a, "-5" as 0xfb), and the stake is then locked under a key nobody holds.
inline zoobc::Result<std::vector<uint8_t>> decode_registry_key(const std::string& input) {
    if (input.length() == 66 && input[3] == '_') {
        std::string prefix = input.substr(0, 3);
        std::transform(prefix.begin(), prefix.end(), prefix.begin(), ::toupper);
        if (prefix != "ZNK" && prefix != "ZBG" && prefix != "ZBR")
            return zoobc::Error{zoobc::ErrorCode::ValidationError,
                                "a registry key is a ZNK_, ZBG_ or ZBR_ address or 64 hex characters, not a " + prefix + "_ address"};
        auto dec = zoobc::crypto::ZoobcAddress::Decode(input);
        if (!dec.IsOk()) return zoobc::Error{dec.GetError()};
        if (dec.Value().size() != 32)
            return zoobc::Error{zoobc::ErrorCode::ValidationError, "decoded key is not 32 bytes"};
        return dec.Value();
    }
    std::string hex = input;
    if (hex.rfind("0x", 0) == 0 || hex.rfind("0X", 0) == 0) hex = hex.substr(2);
    if (hex.length() != 64 || !is_hex_string(hex))
        return zoobc::Error{zoobc::ErrorCode::ValidationError,
                            "key must be 64 hex characters (0-9, a-f) or a ZNK_/ZBG_/ZBR_ address"};
    return hex_to_bytes(hex);
}

// A fundable DataSet object address (ROADMAP §C): "ZBS_..." Reed-Solomon, account type 10.
inline bool is_dataset_address(const std::string& str) {
    std::string upper = str;
    std::transform(upper.begin(), upper.end(), upper.begin(), ::toupper);
    return upper.find("ZBS") == 0;
}

inline bool is_eth_address(const std::string& str) {
    if (str.size() >= 2 && str[0] == '0' && (str[1] == 'x' || str[1] == 'X')) {
        return str.size() == 42;
    }
    return false;
}

inline bool is_btc_address(const std::string& str) {
    if (str.empty()) return false;
    if (str[0] == '1' || str[0] == '3') return true;
    if (str.size() < 3) return false;
    std::string prefix;
    prefix.reserve(5);
    for (size_t i = 0; i < std::min<size_t>(5, str.size()); i++) {
        prefix.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(str[i]))));
    }
    return prefix.rfind("bc1", 0) == 0 || prefix.rfind("tb1", 0) == 0 || prefix.rfind("bcrt1", 0) == 0;
}

// The kind of account a key signs as (zbc-send and zbc-token-transfer: one flag each; tools/account_signers.h). BTC is
// Bitcoin P2PKH (1...), as --btc always was. RecipientType reads only ZBC, ETH and BTC (the recipient's family).
enum class KeyType { ZBC, ETH, BTC, BTC_P2SH, BTC_P2WPKH, BTC_P2TR, SOL, DOT, ADA, XRP, TRX, XTZ, QUANTUM };
inline zbcsign::Kind signer_kind(KeyType t) {
    switch (t) {
        case KeyType::ZBC: return zbcsign::Kind::ZBC;
        case KeyType::ETH: return zbcsign::Kind::ETH;
        case KeyType::BTC: return zbcsign::Kind::BTC_P2PKH;
        case KeyType::BTC_P2SH: return zbcsign::Kind::BTC_P2SH;
        case KeyType::BTC_P2WPKH: return zbcsign::Kind::BTC_P2WPKH;
        case KeyType::BTC_P2TR: return zbcsign::Kind::BTC_P2TR;
        case KeyType::SOL: return zbcsign::Kind::SOL;
        case KeyType::DOT: return zbcsign::Kind::DOT;
        case KeyType::ADA: return zbcsign::Kind::ADA;
        case KeyType::XRP: return zbcsign::Kind::XRP;
        case KeyType::TRX: return zbcsign::Kind::TRX;
        case KeyType::XTZ: return zbcsign::Kind::XTZ;
        case KeyType::QUANTUM: return zbcsign::Kind::QUANTUM;
    }
    return zbcsign::Kind::ZBC;
}
using RecipientType = KeyType;

struct AddressInfo {
    std::vector<uint8_t> address;  // Full address with type prefix
    RecipientType type;
    std::string display;           // Formatted display string
    std::string type_label;
    std::string note;              // how the text was read, when that is not obvious (a Cardano base address)
};

inline std::string get_btc_recipient_label(const std::vector<uint8_t>& address_bytes) {
    if (address_bytes.size() < 4) return "BTC";
    uint32_t t = static_cast<uint32_t>(address_bytes[0]) |
                 (static_cast<uint32_t>(address_bytes[1]) << 8) |
                 (static_cast<uint32_t>(address_bytes[2]) << 16) |
                 (static_cast<uint32_t>(address_bytes[3]) << 24);
    switch (t) {
        case 5: return "BTC P2PKH";
        case 6: return "BTC P2SH";
        case 7: return "BTC P2WPKH";
        case 8: return "BTC P2WSH";
        case 9: return "BTC P2TR";
        case 1: return "BTC (legacy)";
        default: return "BTC";
    }
}

// Parse any address format: ZBC_, ZNK_, 0x (ETH), BTC (1/3/bc1), or 64-char hex
// The chain-wide decoder. Every account type the node supports, resolved by checksum rather than by
// guessing — see include/zoobc/crypto/address_decode.h.
//
// This function used to know four formats out of seventeen, so no CLI tool could pay a Solana,
// Polkadot, Cardano, Ripple, Tron or Tezos account even though the node verifies signatures for all
// of them. It was also unsafe in the other direction: the old is_btc_address() matched ANY string
// starting with 1 or 3, so a Polkadot address became a BITCOIN account nobody could spend from.
//
// `chain_hint` (from --chain) forces a reading. Nothing needs it today — the formats carry their own
// checksums — but an 0x… address is valid on every EVM chain, so the override exists for the day
// ZooBC distinguishes them, and so an operator can overrule a heuristic rather than argue with it.
// zbc-send and zbc-cli say on stderr how they read each address, before they sign (the second reading of 0.7.0, F3):
// "address <text>: read as <form>, account <hex>", for a PERSON before signing. It is printed only when stderr is a
// terminal (isatty(2)), so a capture with 2>&1 (a script, the installer's printed commands) meets nothing new. The one
// variable ZBC_ANNOUNCE_ADDRESSES decides otherwise, read here only: 1 prints it always (still on stderr), 0 never; any
// other value is refused with one line and exit 2, as an unknown option is. What is sent, stdout and every JSON do not
// change. Off for the other tools.
inline bool& announce_addresses() { static bool on = false; return on; }
// -1: the terminal decides; 1: always; 0: never.
inline int& announce_addresses_setting() { static int s = -1; return s; }
// Called by zbc-send and zbc-cli at their start: the announcement on, the variable read (a bad value ends the run, 2).
inline void enable_address_announcement() {
    announce_addresses() = true;
    const char* v = std::getenv("ZBC_ANNOUNCE_ADDRESSES");
    if (v == nullptr) { announce_addresses_setting() = -1; return; }
    const std::string s(v);
    if (s == "1") { announce_addresses_setting() = 1; return; }
    if (s == "0") { announce_addresses_setting() = 0; return; }
    std::cerr << "Error: ZBC_ANNOUNCE_ADDRESSES is 1 (say each address read, on stderr, always) or 0 (never), not '"
              << s << "' (unset: only when stderr is a terminal)" << std::endl;
    std::exit(exit_code::USAGE);
}
inline bool announce_address_now() {
    if (!announce_addresses()) return false;
    const int s = announce_addresses_setting();
    return s == 1 || (s == -1 && ::isatty(STDERR_FILENO) == 1);
}

// What an address is read for. A node's own account (type 17, written as the node's ZNK_ name) receives nothing, approves no
// escrow and takes part in no multi-signature account: every command that names one goes through parse_address, which
// refuses it before anything is signed, in the node's own words (transaction_validator.cpp, NodeAccountRules and its
// MultiSignature case). Names: an address that is only looked up or compared.
enum class AccountUse { Receives, Approves, Participates, Names };
inline std::string node_account_refusal(const std::vector<uint8_t>& account, AccountUse use) {
    if (use == AccountUse::Names || !zoobc::model::HasNodeAccountType(account)) return "";
    return use == AccountUse::Receives ? "a node's own account (type 17) receives nothing: name its owner's account"
         : use == AccountUse::Approves ? "a node's own account (type 17) approves no escrow"
                                       : "a node's own account (type 17) is no participant: it signs node duties only";
}

// A ZooBC account as it is written: ZBC_ for type 0, ZBQ_ for type 18; "" for any other kind. RecipientType::ZBC alone does not
// say it: every kind that is neither Ethereum nor Bitcoin has it, and the 32 bytes of another kind under ZBC_ are an account
// without a key.
inline std::string zooBC_text(const std::vector<uint8_t>& a) {
    if (a.size() == 36 && !a[0] && !a[1] && !a[2] && !a[3]) return zoobc::crypto::ZoobcAddress::Encode(std::vector<uint8_t>(a.begin() + 4, a.end()), "ZBC");
    return zoobc::crypto::quantum_account::AddressText(a);
}

inline zoobc::Result<AddressInfo> parse_address(const std::string& address_str,
                                                const std::string& chain_hint = "", AccountUse use = AccountUse::Receives) {
    AddressInfo info;
    info.display = address_str;

    {
        auto dec = zoobc::crypto::DecodeAccountAddress(address_str,
                                                       zoobc::crypto::ParseAddressChain(chain_hint));
        if (dec.IsOk()) {
            const auto& d = dec.Value();
            if (const std::string no = node_account_refusal(d.address, use); !no.empty())
                return zoobc::Error{zoobc::ErrorCode::ValidationError, no};
            info.address = d.address;
            info.type_label = zoobc::crypto::AccountTypeName(d.account_type);
            // A Cardano base address (addr1q…, payment key + stake part) is read as the account of its payment key, which
            // is written as that key's enterprise address (addr1v…): the stake part holds nothing on ZooBC.
            if (d.chain == "cardano-base") {
                info.display = zbcsign::CardanoEnterprise(std::vector<uint8_t>(d.address.begin() + 4, d.address.end()));
                info.note = address_str + " is read as the account " + info.display + " (the enterprise address of its payment key)";
            }
            // RecipientType only distinguishes the three signing families the tools branch on.
            info.type = (d.account_type == zoobc::util::TransactionUtil::ACCOUNT_TYPE_ETH)
                            ? RecipientType::ETH
                            : ((d.account_type == zoobc::util::TransactionUtil::ACCOUNT_TYPE_BTC ||
                                (d.account_type >= zoobc::util::TransactionUtil::ACCOUNT_TYPE_BTC_P2PKH &&
                                 d.account_type <= zoobc::util::TransactionUtil::ACCOUNT_TYPE_BTC_P2TR))
                                   ? RecipientType::BTC
                                   : RecipientType::ZBC);
            if (announce_address_now())
                std::cerr << "address " << address_str << ": read as " << zoobc::crypto::AccountTypeName(d.account_type)
                          << ", account " << bytes_to_hex(d.address) << std::endl;
            return info;
        }
        // The account decoder knows every form the legacy branches below knew and checks each one (a 64-character key
        // with a non-hex character, a ZTX_ transaction id, a gateway's or relay's machine key, 64 hex characters without
        // --chain zbc, a mixed-case 0x address whose EIP-55 checksum fails): what it refuses is refused, never read
        // another way below (paid, it would reach an account no key holds).
        return zoobc::Error{dec.GetError()};
    }

    if (is_eth_address(address_str)) {
        auto result = Signature::ParseEthAddress(address_str);
        if (result.IsErr()) return zoobc::Error{result.GetError()};
        info.address = result.Value();
        info.type = RecipientType::ETH;
        info.type_label = "ETH (compact)";
        return info;
    }

    if (is_btc_address(address_str)) {
        auto result = Signature::ParseBtcAddress(address_str);
        if (result.IsErr()) return zoobc::Error{result.GetError()};
        info.address = result.Value();
        info.type = RecipientType::BTC;
        info.type_label = get_btc_recipient_label(info.address);
        return info;
    }

    if (is_formatted_address(address_str)) {
        auto result = zoobc::crypto::ZoobcAddress::Decode(address_str);
        if (result.IsErr()) return zoobc::Error{result.GetError()};
        std::vector<uint8_t> pubkey = result.Value();
        info.address.reserve(AccountAddressSize::ZBC_FULL);
        info.address.push_back(0x00); info.address.push_back(0x00);
        info.address.push_back(0x00); info.address.push_back(0x00);
        info.address.insert(info.address.end(), pubkey.begin(), pubkey.end());
        info.type = RecipientType::ZBC;
        info.display = address_str;
        info.type_label = "ZBC";
        return info;
    }

    if (is_dataset_address(address_str)) {
        // ZBS_ DataSet address: same Reed-Solomon scheme, but the 4-byte type prefix is
        // 10 (DataSetAccount), not 0 — so a SendZBC credits the dataset's funding balance.
        auto result = zoobc::crypto::ZoobcAddress::Decode(address_str);
        if (result.IsErr()) return zoobc::Error{result.GetError()};
        std::vector<uint8_t> payload = result.Value();  // 32-byte dataset (creating-tx-hash) id
        info.address.reserve(AccountAddressSize::ZBC_FULL);
        info.address.push_back(0x0A); info.address.push_back(0x00);  // type 10, little-endian
        info.address.push_back(0x00); info.address.push_back(0x00);
        info.address.insert(info.address.end(), payload.begin(), payload.end());
        info.type = RecipientType::ZBC;
        info.display = address_str;
        info.type_label = "DATASET";
        return info;
    }

    if (address_str.length() == 64) {
        std::vector<uint8_t> pubkey = hex_to_bytes(address_str);
        info.address.reserve(AccountAddressSize::ZBC_FULL);
        info.address.push_back(0x00); info.address.push_back(0x00);
        info.address.push_back(0x00); info.address.push_back(0x00);
        info.address.insert(info.address.end(), pubkey.begin(), pubkey.end());
        info.type = RecipientType::ZBC;
        info.display = zoobc::crypto::ZoobcAddress::Encode(pubkey, "ZBC");
        info.type_label = "ZBC";
        return info;
    }

    return zoobc::Error{zoobc::ErrorCode::ValidationError,
        "Invalid address format. Supported: ZBC_, 64-hex, 0x ETH, BTC (1/3/bc1)"};
}

// ============================================================================
// Key derivation
// ============================================================================

// A node's key as its text (ed25519:<64 hex>, ml-dsa-44:<64 hex>; zoobc/crypto/node_key_text.h), whatever follows the word:
// what looks like one is a secret. And a node's proof line (zoobc-node --node-proof), which is none.
inline bool is_node_key_text(const std::string& s) {
    std::string word = s.substr(0, s.find(':'));
    std::transform(word.begin(), word.end(), word.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    return s.find(':') != std::string::npos && (word == "ed25519" || word == "ml-dsa-44");
}
inline bool is_node_proof(const std::string& s) { return s.rfind("ZBCNODE1:", 0) == 0; }
inline const char* const kNodeKeyIsNoAccount =
    "this is a node's key: it signs the node's own duties and its proof of ownership. An account's private key is 64 hex characters";

struct DerivedKeys {
    zoobc::crypto::KeyPair keypair;
    std::vector<uint8_t> sender_address;  // Full address with type prefix
    std::string formatted;                // Display string (ZBC_..., 0x..., etc.)
    std::string type_label;
    KeyType type;
};

// The account a key sends from, in the one form the node's parser carries: the 4-byte type, then the
// type's GetAccountPublicKeyLength bytes. Ethereum 04000000 || Keccak address (the node recovers the key from
// the 65-byte signature); Bitcoin P2PKH 05000000 || HASH160, the 1… address shown (the key rides in the
// signature); ZBC 00000000 || key. A 68-byte Ethereum or 37-byte Bitcoin "full" form is read back as a
// 24-byte address and the rest of the envelope misread, so it never reaches the verifier.
inline std::vector<uint8_t> sender_account_of(KeyType type, const std::vector<uint8_t>& public_key) {
    return zbcsign::AccountOfPublicKey(signer_kind(type), public_key);
}

inline zoobc::Result<DerivedKeys> derive_sender_keys(const std::string& privkey_hex, KeyType type = KeyType::ZBC) {
    if (is_node_key_text(privkey_hex)) return zoobc::Error{zoobc::ErrorCode::ValidationError, kNodeKeyIsNoAccount};
    // A Cardano key may also be a BIP32-Ed25519 extended key kL||kR (128 hex), what Cardano's own wallets hold.
    const bool extended = type == KeyType::ADA && privkey_hex.length() == 128;
    if ((privkey_hex.length() != 64 && !extended) || !is_hex_string(privkey_hex)) {
        return zoobc::Error{zoobc::ErrorCode::ValidationError, type == KeyType::ADA
            ? "A Cardano private key must be 64 hex characters (a 32-byte Ed25519 seed) or 128 (a 64-byte extended key kL||kR)"
            : "Private key must be 64 hex characters (32 bytes)"};
    }

    DerivedKeys keys;
    keys.type = type;
    auto seed = hex_to_bytes(privkey_hex);

    if (type == KeyType::ZBC) {
        keys.keypair.public_key.resize(crypto_sign_ed25519_PUBLICKEYBYTES);
        keys.keypair.private_key.resize(crypto_sign_ed25519_SECRETKEYBYTES);
        if (crypto_sign_ed25519_seed_keypair(keys.keypair.public_key.data(),
                                              keys.keypair.private_key.data(),
                                              seed.data()) != 0) {
            return zoobc::Error{zoobc::ErrorCode::CryptoError, "Failed to derive ZBC keypair from seed"};
        }
        keys.formatted = zoobc::crypto::ZoobcAddress::Encode(keys.keypair.public_key, "ZBC");
        keys.type_label = "ZBC";
        keys.sender_address.resize(4 + 32);
        keys.sender_address[0] = 0x00; keys.sender_address[1] = 0x00;
        keys.sender_address[2] = 0x00; keys.sender_address[3] = 0x00;
        std::copy(keys.keypair.public_key.begin(), keys.keypair.public_key.end(), keys.sender_address.begin() + 4);
        return keys;
    }
    // Every other kind: the shared signer (tools/account_signers.h) gives the key, its typed account and its address.
    auto k = zbcsign::FromSecret(signer_kind(type), seed);
    sodium_memzero(seed.data(), seed.size());
    if (k.IsErr()) return zoobc::Error{k.GetError()};
    keys.keypair.public_key = k.Value().public_key;
    keys.keypair.private_key = k.Value().secret;
    keys.formatted = k.Value().address;
    keys.type_label = k.Value().label;
    keys.sender_address = k.Value().account;
    return keys;
}

// Convenience: derive a ZBC account's keypair only
inline zoobc::Result<zoobc::crypto::KeyPair> derive_zbc_keypair(const std::string& privkey_hex) {
    if (is_node_key_text(privkey_hex)) return zoobc::Error{zoobc::ErrorCode::ValidationError, kNodeKeyIsNoAccount};
    if (privkey_hex.length() != 64 || !is_hex_string(privkey_hex)) {
        return zoobc::Error{zoobc::ErrorCode::ValidationError, "Private key must be 64 hex characters (32 bytes)"};
    }
    auto seed = hex_to_bytes(privkey_hex);
    zoobc::crypto::KeyPair kp;
    kp.public_key.resize(crypto_sign_ed25519_PUBLICKEYBYTES);
    kp.private_key.resize(crypto_sign_ed25519_SECRETKEYBYTES);
    if (crypto_sign_ed25519_seed_keypair(kp.public_key.data(), kp.private_key.data(), seed.data()) != 0) {
        return zoobc::Error{zoobc::ErrorCode::CryptoError, "Failed to derive keypair from seed"};
    }
    return kp;
}

// ============================================================================
// Transaction building
// ============================================================================

static constexpr int32_t ACCOUNT_TYPE_ZBC = 0;
static constexpr int32_t ACCOUNT_TYPE_EMPTY = 2;

// Build transaction bytes for signing (matches Go's GetTransactionBytes format exactly)
// sender_pubkey: 32-byte Ed25519 pubkey (type prefix added automatically for ZBC)
// recipient_address: Full address with type prefix, or empty for no recipient
inline std::vector<uint8_t> build_transaction_bytes(
    int32_t version,
    int64_t timestamp,
    const std::vector<uint8_t>& sender_pubkey,
    const std::vector<uint8_t>& recipient_address,
    uint32_t tx_type,
    int64_t fee,
    const std::vector<uint8_t>& body_bytes,
    const std::vector<uint8_t>& escrow_bytes,
    const std::vector<uint8_t>& message_bytes,
    int64_t survival = 0,
    uint32_t expiry = 0) {

    std::vector<uint8_t> tx_bytes;

    // 1. Transaction Type (4 bytes LE)
    TransactionUtil::WriteUint32LE(tx_bytes, tx_type);

    // 2. Version (1 byte)
    tx_bytes.push_back(static_cast<uint8_t>(version & 0xFF));

    // 3. Timestamp (8 bytes LE)
    TransactionUtil::WriteUint64LE(tx_bytes, static_cast<uint64_t>(timestamp));

    // 4. Sender Account Address (4 bytes type + 32 bytes pubkey)
    TransactionUtil::WriteInt32LE(tx_bytes, ACCOUNT_TYPE_ZBC);
    tx_bytes.insert(tx_bytes.end(), sender_pubkey.begin(), sender_pubkey.end());

    // 5. Recipient Account Address
    if (recipient_address.empty() ||
        std::all_of(recipient_address.begin(), recipient_address.end(), [](uint8_t b) { return b == 0; })) {
        TransactionUtil::WriteInt32LE(tx_bytes, ACCOUNT_TYPE_EMPTY);
    } else {
        // Recipient already includes type prefix - write directly
        tx_bytes.insert(tx_bytes.end(), recipient_address.begin(), recipient_address.end());
    }

    // 6. Fee (8 bytes LE)
    TransactionUtil::WriteUint64LE(tx_bytes, static_cast<uint64_t>(fee));

    // 6b. Survival (8 bytes LE) — version 2 only (rule survival_field); absent in version 1.
    if ((version & 0xFF) >= 2) TransactionUtil::WriteUint64LE(tx_bytes, static_cast<uint64_t>(survival));
    // 6c. Expiry (4 bytes LE) — version 3 only (rule tx_expiry_field, 12 F3): the window in seconds a
    // block may carry the transaction in; 0 = the hour; absent in versions 1 and 2.
    if ((version & 0xFF) >= 3) TransactionUtil::WriteUint32LE(tx_bytes, expiry);

    // 7. Body length (4 bytes LE)
    TransactionUtil::WriteUint32LE(tx_bytes, static_cast<uint32_t>(body_bytes.size()));

    // 8. Body bytes
    tx_bytes.insert(tx_bytes.end(), body_bytes.begin(), body_bytes.end());

    // 9. Escrow
    if (!escrow_bytes.empty()) {
        tx_bytes.insert(tx_bytes.end(), escrow_bytes.begin(), escrow_bytes.end());
    } else {
        TransactionUtil::WriteInt32LE(tx_bytes, ACCOUNT_TYPE_EMPTY);
    }

    // 10. Message length (4 bytes) + message bytes
    TransactionUtil::WriteUint32LE(tx_bytes, static_cast<uint32_t>(message_bytes.size()));
    if (!message_bytes.empty()) {
        tx_bytes.insert(tx_bytes.end(), message_bytes.begin(), message_bytes.end());
    }

    return tx_bytes;
}

// Multi-key-type version: sender_address already has type prefix (for ETH/BTC)
inline std::vector<uint8_t> build_transaction_bytes_multikey(
    int32_t version,
    int64_t timestamp,
    const std::vector<uint8_t>& sender_address,   // Full address with type prefix
    const std::vector<uint8_t>& recipient_address,
    uint32_t tx_type,
    int64_t fee,
    const std::vector<uint8_t>& body_bytes,
    const std::vector<uint8_t>& escrow_bytes,
    const std::vector<uint8_t>& message_bytes,
    int64_t survival = 0,
    uint32_t expiry = 0) {

    std::vector<uint8_t> tx_bytes;
    TransactionUtil::WriteUint32LE(tx_bytes, tx_type);
    tx_bytes.push_back(static_cast<uint8_t>(version & 0xFF));
    TransactionUtil::WriteUint64LE(tx_bytes, static_cast<uint64_t>(timestamp));

    // Sender: write type prefix + key directly
    tx_bytes.insert(tx_bytes.end(), sender_address.begin(), sender_address.end());

    // Recipient
    if (recipient_address.empty() ||
        std::all_of(recipient_address.begin(), recipient_address.end(), [](uint8_t b) { return b == 0; })) {
        TransactionUtil::WriteInt32LE(tx_bytes, ACCOUNT_TYPE_EMPTY);
    } else {
        tx_bytes.insert(tx_bytes.end(), recipient_address.begin(), recipient_address.end());
    }

    TransactionUtil::WriteUint64LE(tx_bytes, static_cast<uint64_t>(fee));
    if ((version & 0xFF) >= 2) TransactionUtil::WriteUint64LE(tx_bytes, static_cast<uint64_t>(survival));
    // 6c. Expiry (4 bytes LE) — version 3 only (rule tx_expiry_field, 12 F3): the window in seconds a
    // block may carry the transaction in; 0 = the hour; absent in versions 1 and 2.
    if ((version & 0xFF) >= 3) TransactionUtil::WriteUint32LE(tx_bytes, expiry);
    TransactionUtil::WriteUint32LE(tx_bytes, static_cast<uint32_t>(body_bytes.size()));
    tx_bytes.insert(tx_bytes.end(), body_bytes.begin(), body_bytes.end());

    if (!escrow_bytes.empty()) {
        tx_bytes.insert(tx_bytes.end(), escrow_bytes.begin(), escrow_bytes.end());
    } else {
        TransactionUtil::WriteInt32LE(tx_bytes, ACCOUNT_TYPE_EMPTY);
    }

    TransactionUtil::WriteUint32LE(tx_bytes, static_cast<uint32_t>(message_bytes.size()));
    if (!message_bytes.empty()) {
        tx_bytes.insert(tx_bytes.end(), message_bytes.begin(), message_bytes.end());
    }
    return tx_bytes;
}

// ============================================================================
// Signing context (signing v2, 2026-09-08)
// ============================================================================
// What a signer signs depends on the chain it signs for. Since node v0.4.0 the verified digest is
//     SHA3-256("ZBC-TX" ‖ genesis_block_hash ‖ unsigned transaction bytes)
// so a signature is valid on exactly one chain. Nodes still on signing v1 verify the bare
// SHA3-256 of the unsigned bytes and report no `signing_version` in /api/v1/node/info. The tools
// ask the node they are about to submit to and follow whatever it enforces, so one binary works
// against both during the transition. `--genesis <hex>` signs for a chain without asking it
// (offline signing, or a node that cannot be reached); `--genesis v1` forces the legacy digest.
struct SigningContext {
    int version = 0;                    // 0 = unresolved, 1 = legacy bare SHA3, 2 = chain-bound
    std::vector<uint8_t> genesis_hash;  // 32 bytes when version == 2
    std::string source;                 // where the rule came from, for --verbose
};

inline SigningContext& signing_context() {
    static SigningContext ctx;
    return ctx;
}

// The chains these tools know, by name and genesis hash: the ones they were built for (config/networks/*, generated
// into known_chains.h) and any the user adds in ZBC_KNOWN_CHAINS ("name=<64 hex>[,name=<64 hex>]"). A tool asks the
// node at --api which chain it serves and signs for it only when it is one of these, or when the user named the chain
// (--genesis <hex>, --network <name>): an address that is mistyped, hijacked or simply another network's must never get
// a signature for a chain the user did not mean.
inline std::vector<std::pair<std::string, std::string>> built_in_chains() {
    std::vector<std::pair<std::string, std::string>> out;
#if __has_include("known_chains.h")
    for (const auto& row : kZbcBuiltInChains) if (row[0]) out.emplace_back(row[0], row[1]);
#endif
    return out;
}
inline std::vector<std::pair<std::string, std::string>> told_chains() {   // ZBC_KNOWN_CHAINS: what the user or this server says
    std::vector<std::pair<std::string, std::string>> out;
    if (const char* e = std::getenv("ZBC_KNOWN_CHAINS"); e && *e) {
        std::stringstream ss(e);
        std::string item;
        while (std::getline(ss, item, ',')) {
            const auto eq = item.find('=');
            if (eq == std::string::npos) continue;
            std::string name = item.substr(0, eq), hex = item.substr(eq + 1);
            std::transform(hex.begin(), hex.end(), hex.begin(), [](unsigned char c) { return std::tolower(c); });
            bool ok = hex.size() == 64;
            for (unsigned char c : hex) ok = ok && std::isxdigit(c);
            if (ok && !name.empty()) out.emplace_back(name, hex);
        }
    }
    return out;
}
inline std::vector<std::pair<std::string, std::string>> known_chains() {
    auto out = built_in_chains();
    for (auto& c : told_chains()) out.push_back(std::move(c));
    return out;
}
// The network a chain's name stands for: its name (devnet) or its chain id (zoobc-dev, what the installer records a server's
// chain under), as config/network-kinds.txt pairs them; any other name stands for itself.
inline std::string network_of_name(const std::string& name) {
#if __has_include("network_kinds.h")
    for (const auto& row : kZbcNetworkKinds) if (row[0] && (name == row[0] || name == row[1])) return row[0];
#endif
    return name;
}
// The genesis hash --network <name> stands for: what ZBC_KNOWN_CHAINS says first, then the chains built in, which are the ones
// of the day the tools were built. Empty when no chain has the name; *two when ZBC_KNOWN_CHAINS gives it to two chains.
inline std::string chain_named(const std::string& name, bool* two) {
    const std::string want = network_of_name(name);
    *two = false;
    for (const auto& chains : {told_chains(), built_in_chains()}) {
        std::string hex;
        for (const auto& c : chains) {
            if (network_of_name(c.first) != want) continue;
            if (!hex.empty() && hex != c.second) *two = true;
            hex = c.second;
        }
        if (!hex.empty()) return hex;
    }
    return std::string();
}
// The name --network gave in this run, empty without it: ensure_signing_context compares its chain with the node's.
inline std::string& network_option() { static std::string name; return name; }
inline std::string known_chain_name(const std::string& genesis_hex) {
    std::string h = genesis_hex;
    std::transform(h.begin(), h.end(), h.begin(), [](unsigned char c) { return std::tolower(c); });
    for (const auto& c : known_chains()) if (c.second == h) return c.first;
    return std::string();
}
inline std::string known_chain_list() {
    std::string s;
    for (const auto& c : known_chains()) s += (s.empty() ? "" : ", ") + c.first;
    return s.empty() ? std::string("none") : s;
}


// The digest a transaction signer signs, under the resolved context. Refuses to guess: a tool
// that silently fell back to v1 would produce signatures the new chain rejects — or, worse, a
// signature that also verifies on a chain the user never meant.
inline zoobc::Result<std::vector<uint8_t>> signing_digest(const std::vector<uint8_t>& tx_bytes) {
    const auto& c = signing_context();
    if (c.version == 2) return TransactionUtil::SigningDigest(tx_bytes, c.genesis_hash);
    if (c.version == 1) return zoobc::crypto::Hash::SHA3_256(tx_bytes);
    return zoobc::Error{zoobc::ErrorCode::Internal,
                        "signing context not resolved: ensure_signing_context() must run first "
                        "(pass --api <node>, or --genesis <hex>)"};
}

// ============================================================================
// Signing (dispatches by key type)
// ============================================================================

struct SignResult {
    std::vector<uint8_t> signature;
    std::vector<uint8_t> tx_bytes_hash;   // the digest that was signed
};

inline zoobc::Result<SignResult> sign_transaction(
    const std::vector<uint8_t>& tx_bytes,
    const DerivedKeys& keys) {

    SignResult sr;

    // One digest for every key type: the node computes it once and hands the same 32 bytes to
    // whichever verifier the sender's account type selects. (The ETH branch used to Keccak the
    // bytes first and the BTC branch used to double-SHA256 them, on top of what the signers do
    // internally — neither matched what the node verifies, so those paths never worked.)
    auto digest = signing_digest(tx_bytes);
    if (!digest.IsOk()) return zoobc::Error{digest.GetError()};
    sr.tx_bytes_hash = digest.Value();

    if (keys.type == KeyType::ZBC) {
        auto sig_result = Signature::Sign(sr.tx_bytes_hash, keys.keypair.private_key);
        if (!sig_result.IsOk()) return zoobc::Error{sig_result.GetError()};
        sr.signature = sig_result.Value();

    } else {
        // Every other kind: the shared signer, in the envelope the node verifies for that account type
        // (Ethereum and Tron: r||s||v over Keccak-256; the Bitcoin kinds and Ripple: the key carried and a compact ECDSA
        // over double SHA-256; Taproot: BIP-340 with the BIP-86 key; Solana: Ed25519; Tezos and Cardano: the key
        // carried and an Ed25519 signature; Polkadot: sr25519; a quantum account: both keys and both signatures).
        zbcsign::Key k;
        k.kind = signer_kind(keys.type);
        k.secret = keys.keypair.private_key;
        k.public_key = keys.keypair.public_key;
        auto sig = zbcsign::SignDigest(k, sr.tx_bytes_hash);
        sodium_memzero(k.secret.data(), k.secret.size());
        if (sig.IsErr()) return zoobc::Error{sig.GetError()};
        sr.signature = sig.Value();
    }

    return sr;
}

// A node's duty: the typed node signature of the same digest, under the duties' own domain (zoobc/core/node_duty.h).
inline zoobc::Result<SignResult> sign_as_node(const std::vector<uint8_t>& tx_bytes, const zoobc::crypto::NodeSigningKey& key) {
    SignResult sr;
    auto digest = signing_digest(tx_bytes);
    if (digest.IsErr()) return zoobc::Error{digest.GetError()};
    sr.tx_bytes_hash = digest.Value();
    auto sig = key.Sign(zoobc::model::kDutyDomain, sr.tx_bytes_hash);
    if (sig.IsErr()) return zoobc::Error{sig.GetError()};
    sr.signature = sig.Value();
    return sr;
}

// ZBC-only signing
inline zoobc::Result<SignResult> sign_transaction_zbc(
    const std::vector<uint8_t>& tx_bytes,
    const zoobc::crypto::KeyPair& owner_keypair) {

    SignResult sr;
    auto hash_result = signing_digest(tx_bytes);
    if (!hash_result.IsOk()) return zoobc::Error{hash_result.GetError()};
    sr.tx_bytes_hash = hash_result.Value();

    auto sig_result = Signature::Sign(sr.tx_bytes_hash, owner_keypair.private_key);
    if (!sig_result.IsOk()) return zoobc::Error{sig_result.GetError()};
    sr.signature = sig_result.Value();
    return sr;
}

// ============================================================================
// Transaction hash (SHA3-256 of tx_bytes + signature)
// ============================================================================

inline zoobc::Result<std::vector<uint8_t>> calculate_tx_hash(
    const std::vector<uint8_t>& tx_bytes,
    const std::vector<uint8_t>& signature) {

    std::vector<uint8_t> complete;
    complete.reserve(tx_bytes.size() + signature.size());
    complete.insert(complete.end(), tx_bytes.begin(), tx_bytes.end());
    complete.insert(complete.end(), signature.begin(), signature.end());
    return zoobc::crypto::Hash::SHA3_256(complete);
}

// ============================================================================
// ProofOfOwnership
// ============================================================================

struct BlockInfo {
    std::vector<uint8_t> hash;
    uint32_t height;
    bool valid;
    bool answered = false;   // the node answered (an answer that cannot be used is no unreachable node)
};


// ============================================================================
// One HTTP client for every tool
// ============================================================================
// The scheme used to be stripped and thrown away: `https://host` became `host` while the port stayed
// 80 and the client stayed plaintext, so every tool silently dialled port 80 in the clear and a
// public gateway answered with a CDN error. Nothing could submit a transaction to an https endpoint.
//
// Parse it once, here, and let the caller stay ignorant of the transport.
struct ApiTarget {
    std::string host;
    int port = 80;
    bool tls = false;
    std::string path_prefix;   // e.g. "/faucet" when the API lives under a sub-path
    std::string why;           // why the URL was refused (then host is empty and no request is made)
};

// One parser of a node's URL for every tool (zoobc/tools/node_url.h ParseNodeUrl, REP2-70 part 5): the scheme (http when
// none), the host (lower case; an IPv6 literal in brackets), the port (1..65535 in digits, else the scheme's), the path
// kept as the API's prefix. A URL it refuses ('@', '?', '#', a backslash, a space or a control character in the host
// part, a port that is no number, another scheme) is refused by parse_params with one line (exit 2); here it leaves the
// host empty and `why` set, so no request leaves for a host the text did not mean (it used to keep "user@host" as the
// host and drop a port it could not read, dialling the scheme's).
inline ApiTarget parse_api_url(const std::string& api_url) {
    ApiTarget t;
    zoobc::tools::NodeUrl n;
    if (!zoobc::tools::ParseNodeUrl(api_url, n, t.why)) return t;
    t.host = n.host;
    t.port = n.port;
    t.tls = n.tls;
    t.path_prefix = n.path_prefix;
    return t;
}

// An API address that is nothing but hex characters is a value from another place (a key in ZBC_API, or after --api): the
// sentence that refuses it, before anything is asked of it or looked up, or empty. Asked also of an --offline run.
inline std::string api_that_may_be_a_key(const std::string& api_url) {
    zoobc::tools::NodeUrl n;
    std::string why;
    return !zoobc::tools::ParseNodeUrl(api_url, n, why) && n.may_be_a_key ? "--api: " + why : std::string();
}

// httplib's Client and SSLClient are unrelated types, so the two paths cannot be collapsed behind a
// reference without a virtual base. A tiny wrapper is less code than the alternative and keeps the
// header/timeout policy in exactly one place.
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
using ZbcHttpClient = httplib::SSLClient;
#endif

// Headers every request carries. httplib adds its own Content-Type when the body form is used, so
// passing one in the Headers map too produced a DUPLICATE Content-Type; and an empty Accept-Encoding
// is malformed. Both are the kind of thing a WAF in front of a gateway rejects out of hand.
inline httplib::Headers zbc_default_headers() {
    return httplib::Headers{{"User-Agent", "zbc-cli/1.0"}, {"Accept", "application/json"}};
}

// --offline (parse_params): this run opens no connection at all. Each command that needs something of a node takes it
// from its arguments or refuses first, naming what to pass; this is the last line: no request leaves the process, the
// call answers a connection error as if nothing listened.
inline bool& offline_run() { static bool offline = false; return offline; }

template <typename Fn>
inline auto with_api_client(const ApiTarget& t, Fn&& fn) -> decltype(fn(std::declval<httplib::Client&>())) {
    using Answer = decltype(fn(std::declval<httplib::Client&>()));
    if (offline_run()) return Answer(nullptr, httplib::Error::Connection);
    // One bound for connect/read/write: --timeout (default 20 s). A transaction command makes two
    // calls, so its worst case is twice this.
    const int to = http_timeout_seconds() > 0 ? http_timeout_seconds() : 20;
    if (t.tls) {
#ifdef CPPHTTPLIB_OPENSSL_SUPPORT
        httplib::SSLClient c(t.host.c_str(), t.port);
        c.set_connection_timeout(to, 0);
        c.set_read_timeout(to, 0);
        c.set_write_timeout(to, 0);
        c.set_follow_location(false);   // a redirect is an answer to report, never followed (a 301 turned the POST into a GET)
        c.set_default_headers(zbc_default_headers());
        return fn(c);
#else
        // Built without TLS: say so rather than dialling plaintext on 443 and reporting a confusing
        // connection error.
        throw std::runtime_error("this build has no TLS support; use an http:// api url");
#endif
    }
    httplib::Client c(t.host.c_str(), t.port);
    c.set_connection_timeout(to, 0);
    c.set_read_timeout(to, 0);
    c.set_write_timeout(to, 0);
    c.set_follow_location(false);
    c.set_default_headers(zbc_default_headers());
    return fn(c);
}

// The genesis hash (64 hex, lower case) of the chain the node at `api_url` says it serves; empty when no node answers with one.
inline std::string served_genesis(const std::string& api_url) {
    try {
        const ApiTarget t = parse_api_url(api_url);
        auto res = with_api_client(t, [&](auto& cl) { return cl.Get((t.path_prefix + "/api/v1/node/info").c_str()); });
        if (!res || res->status != 200) return std::string();
        const json j = json::parse(res->body, nullptr, false);
        if (!j.is_object() || !j.contains("genesis_hash") || !j["genesis_hash"].is_string()) return std::string();
        const std::string gh = j["genesis_hash"].get<std::string>();
        return is_hex_string(gh) && gh.size() == 64 ? bytes_to_hex(hex_to_bytes(gh)) : std::string();
    } catch (const std::exception&) { return std::string(); }
}

// Resolve the signing rule for this run: from --genesis / ZOOBC_GENESIS_HASH, else by asking the
// node at --api which rule it enforces and which chain it is. Idempotent; run before any digest.
// A chain named with --network is compared with the one the node at --api serves, when it answers: a name built into the
// tools is the old chain after a restart. The node's word never replaces the name; the user gives --genesis instead.
inline bool ensure_signing_context(const std::string& api_url,
                                   const std::string& genesis_override,
                                   const std::function<void(const std::string&)>& emit_error) {
    auto& c = signing_context();
    if (c.version != 0) return true;

    std::string wanted = genesis_override;
    if (wanted.empty()) {
        const char* env = std::getenv("ZOOBC_GENESIS_HASH");
        if (env && *env) wanted = env;
    }
    if (wanted == "v1" || wanted == "legacy") {
        c.version = 1; c.source = "--genesis v1 (legacy, unbound)";
        return true;
    }
    if (!wanted.empty()) {
        auto bytes = is_hex_string(wanted) ? hex_to_bytes(wanted) : std::vector<uint8_t>();
        if (bytes.size() != 32) {
            pending_exit_code() = exit_code::USAGE; last_exit_code() = exit_code::USAGE;
            emit_error("--genesis must be the 64-hex genesis block hash (or 'v1' for the legacy digest)");
            return false;
        }
        const std::string named = bytes_to_hex(bytes);
        if (!network_option().empty()) {
            const std::string served = served_genesis(api_url);
            if (!served.empty() && served != named) {
                for (const auto& chain : told_chains()) if (chain.second == named || chain.second == served) zoobc::tools::known_as_chain(chain.second);
                fail(emit_error, exit_code::USAGE, "--network " + network_option() + ": this program knows " + network_option() + " as the chain " + named +
                     ", but the API at " + api_url + " serves the chain " + served + ". Either " + network_option() + " has been restarted since, or this is a node of "
                     "another network. Nothing was signed. Compare " + served + " with the genesis hash given by a source you trust; if it is the same, give --genesis " +
                     served + " instead of --network " + network_option());
                return false;
            }
        }
        c.version = 2; c.genesis_hash = bytes; c.source = "--genesis";
        return true;
    }

    // Ask the node. It reports signing_version (absent on pre-v0.4.0 nodes) and genesis_hash.
    try {
        const ApiTarget t = parse_api_url(api_url);
        auto res = with_api_client(t, [&](auto& cl) {
            return cl.Get((t.path_prefix + "/api/v1/node/info").c_str());
        });
        if (!res) {
            const int code = classify_transport_error(res.error());
            fail(emit_error, code,
                 std::string(code == exit_code::TIMEOUT ? "timed out reading" : "cannot read") +
                 " /api/v1/node/info from " + api_url + " (" + httplib::to_string(res.error()) +
                 ") to learn which chain to sign for; pass --genesis <hex> to sign for a known chain");
            return false;
        }
        if (res->status != 200) {
            fail(emit_error, res->status >= 500 ? exit_code::NODE_BUSY : exit_code::UNREACHABLE,
                 "cannot read /api/v1/node/info from " + api_url + " (HTTP " + std::to_string(res->status) +
                 ") to learn which chain to sign for; pass --genesis <hex> to sign for a known chain");
            return false;
        }
        const json j = json::parse(res->body, nullptr, false);   // no JSON names no chain, as an answer without the two keys
        // No silent fall back to the legacy digest: a signature over it is valid on no chain of today, and an answer
        // without signing_version 2 is not a node of one. --genesis v1 still asks for it by name.
        // Read at its full width: 2 - 2^32 cut to 32 bits is a 2. (A whole number from 0 up is an unsigned one here.)
        const bool v2 = j.is_object() && j.contains("signing_version") && j["signing_version"].is_number_unsigned() &&
                        j["signing_version"].get<uint64_t>() >= 2;
        const std::string gh = j.is_object() && j.contains("genesis_hash") && j["genesis_hash"].is_string() ? j["genesis_hash"].get<std::string>() : std::string();
        if (!v2 || !is_hex_string(gh) || gh.size() != 64) {
            fail(emit_error, exit_code::UNREACHABLE, "the API at " + api_url + " does not name a chain to sign for (no signing_version 2 "
                 "and genesis hash in /api/v1/node/info); pass --genesis <hex> to sign for a known chain");
            return false;
        }
        // The chain is named wherever the signature is made, and must be one these tools know: a node at a mistyped or
        // hostile address could name another chain, and a signature binds to the chain it names.
        const std::string name = known_chain_name(gh);
        if (name.empty()) {
            fail(emit_error, exit_code::USAGE, "the API at " + api_url + " serves chain " + gh + ", which these tools do not know (" +
                 known_chain_list() + "); nothing was signed. To sign for it, name it: --genesis " + gh);
            return false;
        }
        c.version = 2; c.genesis_hash = hex_to_bytes(gh); c.source = api_url;
        std::cerr << "Signing for chain " << name << " (" << gh << ", as reported by " << escape_text(api_url) << ")" << std::endl;
        return true;
    } catch (const std::exception& e) {
        fail(emit_error, exit_code::UNREACHABLE,
             std::string("cannot resolve the chain's signing rule: ") + e.what() + "; pass --genesis <hex>");
        return false;
    }
}

inline BlockInfo fetch_latest_block(const std::string& api_url) {
    BlockInfo info;
    info.valid = false;
    info.height = 0;

    const ApiTarget t = parse_api_url(api_url);
    httplib::Result res = with_api_client(t, [&](auto& c) {
        return c.Get((t.path_prefix + "/api/v1/blocks/latest").c_str());
    });
    info.answered = static_cast<bool>(res);
    if (!res || res->status != 200) return info;

    // Both are signed: a whole number of 32 bits and 32 bytes, or it is no answer (a height above 32 bits was cut, 1.5 became 1).
    const json response = json::parse(res->body, nullptr, false);
    if (!response.is_object()) return info;
    auto hash = response.find("block_hash");
    if (hash == response.end() || *hash == "") hash = response.find("hash");  // the gateway/archival API's name for it
    const auto height = response.find("height");
    if (hash == response.end() || !hash->is_string() || hash->get_ref<const std::string&>().size() != 64 || !is_hex_string(hash->get_ref<const std::string&>()) ||
        height == response.end() || !height->is_number_unsigned() || height->get<uint64_t>() > UINT32_MAX) return info;
    info.hash = hex_to_bytes(hash->get<std::string>());
    info.height = static_cast<uint32_t>(height->get<uint64_t>());
    info.valid = true;
    return info;
}

struct ClaimNotice {
    std::vector<uint8_t> recipient;
    std::string message;
};

// A count of blocks as the wallet writes it: 40320 -> "40,320".
inline std::string grouped_thousands(uint64_t n) {
    std::string d = std::to_string(n), out;
    for (size_t i = 0; i < d.size(); ++i) {
        if (i > 0 && (d.size() - i) % 3 == 0) out += ',';
        out += d[i];
    }
    return out;
}

// How long a claim waits before it executes: the node's node_claim_delay_blocks (GET /api/v1/blockchain/fee-params),
// the compiled NODE_CLAIM_DELAY_BLOCKS when the node does not say.
inline uint64_t fetch_claim_delay_blocks(const std::string& api_url) {
    const ApiTarget t = parse_api_url(api_url);
    auto res = with_api_client(t, [&](auto& c) { return c.Get((t.path_prefix + "/api/v1/blockchain/fee-params").c_str()); });
    if (res && res->status == 200) {
        try {
            const auto j = json::parse(res->body);
            if (j.contains("node_claim_delay_blocks") && j["node_claim_delay_blocks"].is_number_unsigned()) {
                const uint64_t d = j["node_claim_delay_blocks"].get<uint64_t>();
                if (d > 0) return d;
            }
        } catch (...) {}
    }
    return zoobc::constants::NODE_CLAIM_DELAY_BLOCKS;
}

// The notice's words, as the wallet writes them: the block it executes at is not known before the claim is mined.
inline std::string claim_notice_text(const std::string& node_key_hex, uint64_t delay_blocks) {
    return "Claim on your node " + node_key_hex + ". It executes " + grouped_thousands(delay_blocks) +
           " blocks after the block that carries this claim, unless you remove the node with your owner key.";
}

// The claim's notice to the node's registered owner. `owner` (the node's registered owner account) comes from the
// arguments when given (zbc-cli claim-node --node-owner); otherwise it is asked of the node. The wait is the node's
// figure when the tool asks the node anything for this claim (`ask_node`), the compiled one otherwise.
inline zoobc::Result<ClaimNotice> build_claim_notice(
    const std::string& api_url,
    const std::vector<uint8_t>& node_public_key,
    const std::vector<uint8_t>& claimer_public_key,
    bool ask_node = true,
    const std::vector<uint8_t>* owner = nullptr) {
    const std::string wanted = bytes_to_hex(node_public_key);
    auto noticeFor = [&](const std::vector<uint8_t>& recipient) -> zoobc::Result<ClaimNotice> {
        ClaimNotice notice;
        notice.recipient = recipient;
        auto claimer = TransactionUtil::BuildAccountAddress(TransactionUtil::ACCOUNT_TYPE_ZBC, claimer_public_key);
        if (claimer == notice.recipient) return notice;
        if (notice.recipient.empty()) return zoobc::Error{zoobc::ErrorCode::ValidationError, "The registered node has no owner account"};
        const uint64_t delay = ask_node ? fetch_claim_delay_blocks(api_url) : zoobc::constants::NODE_CLAIM_DELAY_BLOCKS;
        notice.message = claim_notice_text(wanted, delay);
        return notice;
    };
    if (owner) return noticeFor(*owner);
    const ApiTarget t = parse_api_url(api_url);
    auto res = with_api_client(t, [&](auto& c) { return c.Get((t.path_prefix + "/api/v1/nodes").c_str()); });
    if (!res || res->status != 200) return zoobc::Error{zoobc::ErrorCode::NetworkError, "Failed to fetch the registered node owner from " + api_url};
    try {
        auto response = json::parse(res->body);
        for (const auto& node : response["nodes"]) {
            if (node.value("node_public_key", "") != wanted) continue;
            return noticeFor(hex_to_bytes(node.value("account_address", "")));
        }
    } catch (const std::exception& e) {
        return zoobc::Error{zoobc::ErrorCode::NetworkError, std::string("Cannot read the registered node owner: ") + e.what()};
    }
    return zoobc::Error{zoobc::ErrorCode::NotFound, "The node key is not in the node's registry"};
}

// The proof of ownership made here, with the node's key: over the newest block, or over `at` (zbc-cli --block-height and
// --block-hash). The node's own code makes it (zoobc/transaction/node_ownership.h). `account`: the typed account that sends it.
inline zoobc::Result<std::vector<uint8_t>> build_proof_of_ownership(const std::vector<uint8_t>& account, const zoobc::crypto::NodeSigningKey& node_key,
                                                                  const std::string& api_url, const BlockInfo* at = nullptr) {
    const BlockInfo block = at ? *at : fetch_latest_block(api_url);
    if (!block.valid) return zoobc::Error{block.answered ? zoobc::ErrorCode::Internal : zoobc::ErrorCode::NetworkError, "Failed to fetch latest block from " + api_url};
    std::vector<uint8_t> message = account;
    message.insert(message.end(), block.hash.begin(), block.hash.end());
    TransactionUtil::WriteUint32LE(message, block.height);
    return zoobc::transaction::MakeNodeOwnershipProof(node_key, message);
}

// ============================================================================
// HTTP submission
// ============================================================================

struct SubmitResult {
    int http_code;
    std::string response_body;
    json response_json;
    bool ok;
    httplib::Error transport_error = httplib::Error::Success;  // set when http_code == 0
    std::string location;   // a 3xx answer's Location
    std::string retry_after;   // a 429's or 503's Retry-After (seconds), when the answer gives one
};

// Whose words a 4xx carries, and what a failed POST came to: zoobc/tools/post_outcome.h, the one reading every program
// that sends a transaction uses (these tools, zbc-cli submit, the multisig submit, the MetaMask adapter).
inline std::string gateway_code(const SubmitResult& sr) { return zoobc::tools::GatewayCode(sr.response_json); }
inline bool node_words(const SubmitResult& sr) { return zoobc::tools::NodeWords(sr.response_json); }
inline const char* post_outcome(const SubmitResult& sr) {
    return zoobc::tools::PostOutcome(sr.http_code, sr.transport_error, sr.response_json);
}

// The outcome with its exit code (tools/README.md "Exit codes"; no code changes its meaning) and the words to show.
//   refused: the node's words, classified as before (4 insufficient_balance, 5 fee_too_low, 7 not_found, 6 rejected);
//   no connection, no answer in time: 3 node_unreachable / 8 timeout, as before; a 5xx: 9 node_busy, as before (a node's
//   503 in its words, refused for load before anything was staged, is outcome not_sent: B34 item 4);
//   a 429: 9 node_busy (backpressure); a gateway's own refusal to forward, or a 4xx in no node's words: 3 node_unreachable
//   (no node's answer came through that address); a redirect: 3; a 2xx that names nothing: 6, as before.
struct PostVerdict { std::string outcome; int code = 0; std::string error; };
inline PostVerdict judge_post(const SubmitResult& sr, const std::string& api_url) {
    PostVerdict v;
    v.outcome = post_outcome(sr);
    std::string said = sr.response_body;
    if (sr.response_json.is_object() && sr.response_json.contains("error") && sr.response_json["error"].is_string())
        said = sr.response_json["error"].get<std::string>();
    const std::string gw = gateway_code(sr);
    if (gw.size() && sr.response_json.contains("message") && sr.response_json["message"].is_string())
        said = gw + ": " + sr.response_json["message"].get<std::string>();
    const std::string status = "HTTP " + std::to_string(sr.http_code);
    if (sr.http_code == 0) {
        v.code = classify_transport_error(sr.transport_error);
        v.error = "Failed to submit transaction: " + sr.response_body;
    } else if (v.outcome == "not_accepted") {
        v.code = exit_code::UNREACHABLE;
        v.error = "the API at " + api_url + " answered a redirect (" + status + " to " +
                  (sr.location.empty() ? std::string("no Location") : sr.location) + ") and took nothing; give the address it names as --api";
    } else if (sr.http_code >= 200 && sr.http_code < 300) {
        v.code = exit_code::REJECTED;
        v.error = "the API at " + api_url + " answered " + status + " without naming this transaction (no matching transaction_hash): "
                  "it may not be a ZooBC node";
    } else if (v.outcome == "not_sent" && sr.http_code == 503) {
        // The node refused it for load (memory, staging full, a full pool, emergency mode, ...) before staging anything:
        // not sent, and the same bytes may go again after its Retry-After (B34 item 4, the owner's decision).
        v.code = exit_code::NODE_BUSY;
        v.error = "NOT sent: the node at " + api_url + " refused it for load (" + status + ": " + said + "); nothing was taken: "
                  "send the same signed bytes again" + (sr.retry_after.empty() ? std::string(" later") : " after " + sr.retry_after + " s (Retry-After)");
    } else if (v.outcome == "refused" || sr.http_code >= 500) {
        v.code = classify_node_error(sr.http_code, said);
        v.error = said;
    } else if (sr.http_code == 429) {
        v.code = exit_code::NODE_BUSY;
        v.error = "the API at " + api_url + " took nothing (" + status + ", too many requests" + (said.empty() ? "" : ": " + said) + ")";
    } else if (v.outcome == "not_sent") {
        v.code = exit_code::UNREACHABLE;
        v.error = "the gateway at " + api_url + " did not forward it (" + status + " " + said + "): no node received it from this request";
    } else {
        v.code = exit_code::UNREACHABLE;
        v.error = "the API at " + api_url + " answered " + status + " in no node's words (" +
                  (said.size() > 200 ? said.substr(0, 200) + "..." : said) + "): whether a node received it is unknown";
    }
    v.error = without_typed_keys(v.error);   // the address as it was typed may hold a key pasted into the wrong place
    return v;
}

inline SubmitResult submit_transaction(const std::string& api_url, const std::string& json_payload) {
    SubmitResult sr;
    sr.ok = false;
    sr.http_code = 0;

    const ApiTarget t = parse_api_url(api_url);
    httplib::Result res;
    try {
        res = with_api_client(t, [&](auto& c) {
            // No Headers overload: httplib sets Content-Type from the last argument, and passing it
            // in a Headers map as well emitted the header TWICE.
            return c.Post((t.path_prefix + "/api/v1/transactions").c_str(), json_payload, "application/json");
        });
    } catch (const std::exception& e) {
        sr.response_body = e.what();
        sr.transport_error = httplib::Error::Connection;
        return sr;
    }

    if (!res) {
        sr.transport_error = res.error();
        sr.response_body = (classify_transport_error(res.error()) == exit_code::TIMEOUT ? "Timed out: " : "Connection failed: ") +
                           httplib::to_string(res.error());
        return sr;
    }

    sr.http_code = res->status;
    sr.response_body = res->body;
    sr.response_json = json::parse(sr.response_body, nullptr, false);
    sr.ok = sr.http_code >= 200 && sr.http_code < 300;   // and it names the transaction (answer_names, asked by every caller)
    if (sr.http_code >= 300 && sr.http_code < 400) sr.location = res->get_header_value("Location");
    sr.retry_after = res->get_header_value("Retry-After");
    return sr;
}

// A 2xx counts only when the answer names the transaction that was sent: anything else (a page in front of the API,
// another service on that port) took the bytes without saying what became of them.
inline bool answer_names(const SubmitResult& sr, const std::string& tx_hash_hex) {
    if (!sr.response_json.is_object() || !sr.response_json.contains("transaction_hash") || !sr.response_json["transaction_hash"].is_string())
        return false;
    std::string h = sr.response_json["transaction_hash"].get<std::string>();
    std::transform(h.begin(), h.end(), h.begin(), [](unsigned char c) { return std::tolower(c); });
    return h == tx_hash_hex;
}

// ============================================================================
// Escrow handling
// ============================================================================

struct EscrowParams {
    std::string approver;
    int64_t commission = 0;
    int64_t timeout = 0;
    std::string instruction;
    bool active = false;
    // Funding a receiver-issued EscrowRequest (zbc-cli fund-escrow-request): the envelope is
    // multi-party and links the request; the approver is given as the request's stored bytes.
    int64_t escrow_request_id = 0;
    std::vector<uint8_t> approver_bytes;
};

inline zoobc::Result<std::vector<uint8_t>> build_escrow_data(
    const EscrowParams& params, json& escrow_json) {

    zoobc::model::Escrow escrow_value;
    if (!params.approver_bytes.empty()) {
        escrow_value.approver_address = params.approver_bytes;
    } else {
        auto approver_result = parse_address(params.approver, "", AccountUse::Approves);
        if (!approver_result.IsOk()) {
            return zoobc::Error{approver_result.GetError()};
        }
        escrow_value.approver_address = approver_result.Value().address;
    }
    escrow_value.commission = params.commission;
    escrow_value.timeout = params.timeout;
    escrow_value.instruction = params.instruction;
    escrow_value.multi_party = params.escrow_request_id != 0;
    escrow_value.escrow_request_id = params.escrow_request_id;
    auto bytes = TransactionUtil::GetEscrowBytes(escrow_value);

    escrow_json = {
        {"approver_address", bytes_to_hex(escrow_value.approver_address)},
        {"commission", escrow_value.commission},
        {"timeout", escrow_value.timeout}
    };
    if (!escrow_value.instruction.empty()) {
        escrow_json["instruction"] = escrow_value.instruction;
    }
    if (escrow_value.multi_party) {
        escrow_json["multi_party"] = true;
        escrow_json["escrow_request_id"] = std::to_string(escrow_value.escrow_request_id);
    }

    return bytes;
}

// ============================================================================
// CLI parameter framework
// ============================================================================

// A user-facing 64-bit identifier, parsed strictly.
//
// std::stoll stops at the first character it cannot use and returns the prefix it managed, WITHOUT
// throwing. So a pasted 64-hex transaction hash beginning "0b82…" parses as 0, the command is built
// against an id that cannot exist, the node correctly says it does not, and the tool reports
// success on an operation that did nothing. That is the worst shape a failure can take: the
// operator is told the liquid payment is stopped while it carries on streaming.
//
// Reported against liquid-payment-stop by a tester on 2026-09-18, who then swept the family and
// found the same parse on trigger_id and schedule_id. Refusing input is always better than
// reinterpreting it.
// A field of the body behind a length of two bytes. What does not fit is refused, never cut: a token's name of 65,536 bytes was signed as
// an empty one with the name behind it.
template <class Bytes>
inline void put_bytes16(std::vector<uint8_t>& body, const Bytes& v, const char* field) {
    if (v.size() > 65535) throw std::runtime_error(std::string(field) + " is longer than 65535 bytes");
    body.push_back(static_cast<uint8_t>(v.size() & 0xff)); body.push_back(static_cast<uint8_t>(v.size() >> 8));
    body.insert(body.end(), v.begin(), v.end());
}

inline int64_t parse_id_i64(const std::string& in, const char* field) {
    // A malformed id is a usage error, not an internal one: the JSON and the process exit code
    // both have to say so, or a script cannot tell "you typed it wrong" from "the tool broke".
    auto refuse = [field](const std::string& why) -> std::runtime_error {
        pending_exit_code() = exit_code::USAGE;
        last_exit_code() = exit_code::USAGE;
        return std::runtime_error(std::string(field) + " " + why);
    };

    std::string s;
    for (char c : in) if (c != ' ' && c != '\t' && c != ',' && c != '_') s.push_back(c);
    if (s.empty()) throw refuse("is empty");

    // Name the mistake people actually make. The explorer, the wallet and every bug report show a
    // transaction as 64 hex characters, so that is what a tester pastes; this field wants the id.
    if (s.size() == 64) {
        bool hex = true;
        for (char c : s) if (!std::isxdigit(static_cast<unsigned char>(c))) { hex = false; break; }
        if (hex)
            throw refuse("looks like a 64-character transaction HASH, not an id. This field wants the "
                         "numeric id: the first 8 bytes of that hash read as a little-endian signed "
                         "64-bit integer. The explorer shows it beside the hash.");
    }

    size_t i = (s[0] == '-' || s[0] == '+') ? 1 : 0;
    if (i >= s.size()) throw refuse("is not a number: " + in);
    for (size_t k = i; k < s.size(); k++)
        if (!std::isdigit(static_cast<unsigned char>(s[k]))) throw refuse("must be a whole number, got: " + in);
    try {
        size_t pos = 0;
        long long v = std::stoll(s, &pos);
        if (pos != s.size()) throw std::out_of_range("trailing");
        return static_cast<int64_t>(v);
    } catch (const std::exception&) {
        throw refuse("is out of range for a 64-bit id: " + in);
    }
}

struct ParamDef {
    std::string name;            // Display name for help
    std::string json_key;        // Key in JSON input
    std::string prompt;          // Prompt text for interactive mode
    std::string default_value;   // Default if empty
    bool required = true;
    std::function<bool(const std::string&)> validator;
};

struct ToolConfig {
    std::string name;            // Tool display name (e.g., "ZooBC Transfer Tool")
    std::string description;     // One-line description
    std::vector<ParamDef> params;
    uint32_t tx_type;
    bool has_recipient = false;
    bool needs_poown = false;
    bool supports_multi_key = false;
    // --token names the coin of the one transaction kind that has one (a liquid payment); any other tool refuses it
    // instead of building its own body without it: zbc-send --token N sent ZBC.
    bool takes_token = false;
};

struct ParsedParams {
    std::vector<std::string> values;  // Positional param values (indexed by params order)
    // --rule <name>=on|off: the state of a rule at the block the transaction goes into, stated by the operator where
    // no node is asked (rule_form).
    std::map<std::string, bool> rule_forms;
    bool json_output = true;
    KeyType sender_type = KeyType::ZBC;
    std::string message_text;
    bool encrypt_message = false;  // --encrypt: seal the message to the recipient's key
    EscrowParams escrow;
    std::string api_url = "http://localhost:8080";
    // --genesis: sign for this chain (64-hex genesis block hash) without asking the node, or "v1"
    // for the legacy unbound digest. Empty = ask --api which rule it enforces.
    std::string genesis_hex;
    int64_t fee = 5000000;   // 0.05 ZBC — above the node minimum (~0.025); 0.01 was rejected "fee too low"
    bool fee_given = false;  // the fee was given (--fee, the positional fee, JSON "fee", typed at the prompt): never replaced
    bool fee_must_be_asked = false;        // nothing is signed on an assumed fee (the release authority's naming)
    const char* fee_option = "--fee";      // the option that gives this fee, as the messages name it
    bool fee_is_inner = false;             // the fee of the transaction inside a multisig: an assumed one is always said
    int64_t token_id = 0;  // --token: stream a colored-coin token instead of ZBC (liquid payment)
    bool token_given = false;   // --token was typed, --token 0 (ZBC) too
    // --chain: read the recipient as this chain. Detection is by checksum and needs no help, but an
    // 0x… address is valid on every EVM chain, so an explicit answer must always be possible.
    std::string chain;
    // --hex: a `message` parameter (sign-message / verify-message) is hex-encoded bytes, not text.
    bool hex_input = false;
    // --offline: build, sign and hash, print every intermediate byte string and exit without
    // submitting. Nothing is asked of a node, so the chain must be named with --genesis.
    bool offline = false;
    // --timestamp <unix seconds>: the transaction timestamp, instead of the clock. 0 = now.
    // Fixing it makes a signed transaction reproducible, which is what test vectors need.
    int64_t timestamp = 0;
    // --survival <units>: the transaction's own survival deposit (rule survival_field). Non-zero
    // makes it a version-2 transaction; it opens the transaction's longevity record, is never
    // refunded, and must be 0 or at least the minimum deposit (10000000 = 0.1 ZBC).
    int64_t survival = 0;
    // --expiry <seconds>: the transaction's own expiry window (rule tx_expiry_field, 12 F3). Non-zero
    // makes it a version-3 transaction: a block may carry it within that many seconds of its
    // timestamp instead of the hour; at most 86400 (a day). For a stall, a lead or a partition.
    uint32_t expiry = 0;
    // --unsigned (zbc-cli, air-gap signing, tools/airgap.h): build the transaction for the account named by
    // --from WITHOUT its key, and print it as an UNSIGNED file for `zbc-cli sign-tx` on an offline computer.
    bool unsigned_tx = false;
    std::string unsigned_command;   // the zbc-cli command that built it, recorded in the file
    std::string unsigned_note;      // --note: free text carried in the file (shown by the signer, not checked)
};

// The timestamp a transaction is built with: --timestamp when given, else now.
inline int64_t transaction_timestamp(const ParsedParams& p) {
    return p.timestamp > 0 ? p.timestamp : static_cast<int64_t>(std::time(nullptr));
}

// An order's, a stop order's or a swap offer's own expiry is a Unix time, 0 = until cancelled. One at or before the
// transaction's own time (a duration given instead: 3600 is 1970-01-01 01:00) signs an object already expired, which pays
// its fee (and an order the market's rent) for nothing; refused as a usage error. Not asked of a market order (flag bit
// 0), which never rests, so its expiry does nothing.
inline void require_future_expiry(int64_t expiry, const ParsedParams& p) {
    const int64_t at = transaction_timestamp(p);
    if (expiry != 0 && expiry <= at)
        throw std::runtime_error("expiry " + std::to_string(expiry) + " is not after the transaction's time " + std::to_string(at) +
                                 ": it is a Unix time in seconds (for example now + 3600), 0 = until cancelled");
}

// Whether the node at api_url applies `rule` to its next block: 1 yes, 0 no (with the height it starts at), -1 unknown
// (offline, or the node did not answer /api/v1/blockchain/rules). Never decides alone: an unknown state builds what the
// user's input asks for and the node judges it.
inline int node_rule_active(const ParsedParams& params, const std::string& rule, uint32_t* from_height = nullptr) {
    if (params.offline) return -1;
    try {
        const ApiTarget t = parse_api_url(params.api_url);
        auto res = with_api_client(t, [&](auto& c) { return c.Get((t.path_prefix + "/api/v1/blockchain/rules").c_str()); });
        if (!res || res->status != 200) return -1;
        const json j = json::parse(res->body);
        if (!j.is_object() || !j.contains("rules") || !j["rules"].is_array()) return -1;
        for (const auto& r : j["rules"]) {
            if (!r.is_object() || r.value("name", std::string()) != rule) continue;
            if (!r.contains("active_next_block") || !r["active_next_block"].is_boolean()) return -1;
            if (from_height && r.contains("height") && r["height"].is_number_unsigned()) *from_height = r["height"].get<uint32_t>();
            return r["active_next_block"].get<bool>() ? 1 : 0;
        }
        return 0;   // a node that does not list the rule does not have it
    } catch (const std::exception&) {
        return -1;
    }
}

// Where a rule changes what a transaction carries or what is signed, a tool signs the form the block the transaction goes
// into takes, never a guess: online, the node says whether the rule applies to its next block (GET
// /api/v1/blockchain/rules, active_next_block, the block a transaction submitted now is judged by); offline, or when the
// node does not say, the operator states it with --rule <rule>=on|off. A stated form the node contradicts is refused.
// The form, or nothing with *why set.
inline std::optional<bool> rule_form_of(const ParsedParams& params, const std::string& rule, std::string& why, uint32_t* from_height = nullptr) {
    const auto stated = params.rule_forms.find(rule);
    const int node = node_rule_active(params, rule, from_height);
    if (node >= 0) {
        if (stated != params.rule_forms.end() && stated->second != (node == 1)) {
            why = "--rule " + rule + "=" + (stated->second ? "on" : "off") + ", but the node at " + params.api_url + " says the rule " +
                  (node == 1 ? "applies" : "does not apply") + " to its next block; nothing was signed";
            return std::nullopt;
        }
        return node == 1;
    }
    if (stated != params.rule_forms.end()) return stated->second;
    why = std::string(params.offline ? "offline, no node says" : "the node at " + params.api_url + " did not say") + " whether rule " + rule +
          " applies to the block this transaction goes into, and what it signs depends on it: state it with --rule " + rule +
          "=on or --rule " + rule + "=off (the chain's GET /api/v1/blockchain/rules, active_next_block, says which); nothing was signed";
    return std::nullopt;
}
// The same, reported: 0 with *active set, or the exit code after the refusal was emitted.
inline int rule_form(const ParsedParams& params, const std::string& rule, bool* active, const std::function<void(const std::string&)>& emit_error,
                     uint32_t* from_height = nullptr) {
    std::string why;
    const auto form = rule_form_of(params, rule, why, from_height);
    if (!form) return fail(emit_error, exit_code::USAGE, why);
    *active = *form;
    return 0;
}

// The body of an ApprovalEscrow (approval 0 approve, 1 reject, 2 expire; `hash` the escrowed transaction's 32-byte hash).
// Rule escrow_every_kind: the approval of an escrow on a Deferred kind (transaction/escrow_kinds.h) states the size of the
// effect it applies (the 42-byte body), which its block counts. To approve, the escrowed transaction's signed bytes are
// read (`escrowed_hex` when given, else the node's GET /api/v1/transactions/<hash>, transaction_bytes), checked to hash to
// `hash`, and the figures computed as the chain computes them (escrow_kinds::EffectFigures); they are shown on stderr
// and put in `ex` before anything is signed. A reject, an expire and the approval of a SendZBC or TransferToken escrow keep
// the 36-byte body; offline without the escrowed bytes the 36-byte approval is built as before (the node refuses it for
// a Deferred escrow, saying so). The 42-byte body only where the rule applies to the next block (the node's word, or
// --rule escrow_every_kind=on|off offline): below it nothing is signed. 0, or the exit code after emit_error.
inline int approval_escrow_body(const ParsedParams& params, int approval, const std::vector<uint8_t>& hash, const std::string& escrowed_hex,
                                json& ex, std::vector<uint8_t>& body, const std::function<void(const std::string&)>& emit_error) {
    body = TransactionUtil::GetApprovalEscrowBodyBytes(static_cast<zoobc::model::EscrowApproval>(approval), hash);
    if (approval != 0) return 0;
    const std::string hash_hex = bytes_to_hex(hash);
    std::vector<uint8_t> escrowed_bytes;
    if (!escrowed_hex.empty()) {
        if (!is_hex_string(escrowed_hex)) return fail(emit_error, exit_code::USAGE, "the escrowed transaction's bytes must be hex");
        escrowed_bytes = hex_to_bytes(escrowed_hex);
    } else if (params.offline) {
        return 0;
    } else {
        const ApiTarget t = parse_api_url(params.api_url);
        auto res = with_api_client(t, [&](auto& c) { return c.Get((t.path_prefix + "/api/v1/transactions/" + hash_hex).c_str()); });
        if (!res) return fail(emit_error, exit_code::UNREACHABLE, "cannot reach the node at " + params.api_url + " to read the escrowed transaction");
        if (res->status == 200) {
            const json j = json::parse(res->body, nullptr, false);
            if (j.is_object() && j.contains("transaction_bytes") && j["transaction_bytes"].is_string() &&
                is_hex_string(j["transaction_bytes"].get<std::string>()))
                escrowed_bytes = hex_to_bytes(j["transaction_bytes"].get<std::string>());
        }
        if (escrowed_bytes.empty())
            return fail(emit_error, exit_code::NOT_FOUND, "the node at " + params.api_url + " did not give the escrowed transaction " + hash_hex +
                        " (GET /api/v1/transactions/<hash>, transaction_bytes): its kind decides what the approval states; nothing was signed");
    }
    auto hashed = zoobc::crypto::Hash::SHA3_256(escrowed_bytes);
    if (hashed.IsErr() || hashed.Value() != hash)
        return fail(emit_error, exit_code::USAGE, "the escrowed transaction's bytes do not hash to " + hash_hex + "; nothing was signed");
    auto escrowed = TransactionUtil::ParseTransactionBytes(escrowed_bytes, true);
    if (escrowed.IsErr())
        return fail(emit_error, exit_code::USAGE, "the escrowed transaction's bytes do not parse: " + escrowed.GetError().ToString());
    namespace ek = zoobc::transaction::escrow_kinds;
    const auto type = escrowed.Value().transaction_type;
    const auto mode = ek::Of(type).mode;
    const std::string kind = zoobc::TransactionTypeToString(type);
    ex["escrowed_kind"] = kind;
    ex["escrow_mode"] = ek::ModeName(mode);
    if (mode != ek::Mode::Deferred) return 0;
    bool active = false;
    if (int rc = rule_form(params, "escrow_every_kind", &active, emit_error); rc != 0) return rc;
    if (!active)
        return fail(emit_error, exit_code::USAGE, "the escrowed transaction is a " + kind + ": its approval states the size of the effect it "
                    "applies (a 42-byte body), which the chain takes only under rule escrow_every_kind, and the rule does not apply to "
                    "the next block; nothing was signed");
    ek::Figures f;
    if (!ek::EffectFigures(escrowed.Value(), f))
        return fail(emit_error, exit_code::USAGE, "the escrowed transaction's effect cannot be stated (its size does not fit the body); nothing was signed");
    body = TransactionUtil::GetApprovalEscrowBodyBytes(zoobc::model::EscrowApproval::Approve, hash, f.bytes, f.actions);
    ex["effect_bytes"] = f.bytes;
    ex["effect_actions"] = f.actions;
    std::cerr << "approve-escrow: the escrowed transaction is a " << kind << " (Deferred): approving applies its effect, " << f.bytes
              << " bytes and " << f.actions << " action(s), which the approval states (42-byte body)" << std::endl;
    return 0;
}

// The fee a transaction starts from when none is given (0.05 ZBC, the ParsedParams default).
constexpr int64_t kDefaultFee = 5000000;
// The most the tools pay by themselves when a node names the price (default_fee_by_size): a hundred times the default. A
// node that lies, or a fee scale risen that far, is the owner's to judge with --fee.
constexpr int64_t kAskedFeeCeiling = 100 * kDefaultFee;

// Rule attest_fee_free_protocol_ids_only: an AttestEvent is a fee-free duty only for an event id the protocol defines at
// the block it goes into; any other id pays at least the floor. The definition is the chain's own
// (transaction/fee_free_attestation.h IsFeeFreeAttestationId, which the validator asks too), each rule it reads asked of
// the node for the next block, or stated offline (rule_form). parse_params starts every attestation at 0 (rule
// duty_fee_free); when no fee was given and the id is not fee-free there, the fee becomes the default where the rule
// applies, and stays 0 where it does not yet. Returns 0, or the exit code after the refusal was emitted.
//
// Who sends decides (release 0.7.2). A node sends from its own account (address type 17), pays nothing and attests any
// event (rule node_attests_any_event): read_attester and run_node_duty, never this function. An ordinary account sends here:
//   - a protocol id: a node's duty, so an ordinary account's is refused by the chain; refused here with the words that say how a
//     node's key is written (before 0.7.2 it was the same bare digits as an account's);
//   - an id the release authority names with a paid attestation (an opening ZBOPEN3, a guardian's naming ZBGRD3:
//     bridge_set_state::IsAuthorityNamingWith, the chain's own list): the fee the node names for it (default_fee_by_size, at
//     least kDefaultFee), or none is signed. Offline no node can say it: refused with one line, never a silent 0;
//   - any other id: the ordinary fee.
// `body_length` is the attestation body's (4 + id + 4 + value).
inline int apply_attest_default_fee(ParsedParams& params, const std::string& event_id, const std::function<void(const std::string&)>& emit_error,
                                    size_t body_length = 0) {
    if (params.fee_given && params.fee > 0) return 0;
    int rc = 0;
    auto rule_on = [&](const char* rule) {
        bool on = false;
        if (rc == 0) rc = rule_form(params, rule, &on, emit_error);
        return rc == 0 && on;
    };
    const bool authority_naming = zoobc::transaction::bridge_set_state::IsAuthorityNamingWith(event_id, rule_on);
    if (rc) return rc;
    if (authority_naming && !params.fee_given) {
        if (params.offline)
            return fail(emit_error, exit_code::USAGE,
                        event_id.substr(0, event_id.find(':') + 1) + " from an ordinary account pays by size, and offline no node says how much: give --fee, "
                        "the fee a node's GET /api/v1/blockchain/estimate-fee?type=17&body_length=" + std::to_string(body_length) + "&sender=<this account's "
                        "address> names. A bridge node's vote is free: give the node's key with its type (ed25519:... or ml-dsa-44:...); nothing was signed");
        params.fee = kDefaultFee;
        params.fee_must_be_asked = true;
        return 0;
    }
    const bool fee_free = zoobc::transaction::IsFeeFreeAttestationId(event_id, rule_on);
    if (rc) return rc;
    if (authority_naming || fee_free)
        return fail(emit_error, exit_code::USAGE, "an attestation of " + event_id.substr(0, event_id.find(':') + 1) + " with fee 0 is a registry node's "
                    "duty, signed with the node's key, and " + zoobc::crypto::NodeKeyFromText(std::string()).GetError().message + "; nothing was signed");
    if (!params.fee_given) params.fee = kDefaultFee;
    return 0;
}

// Check if stdin is a terminal (not piped)
inline bool is_stdin_terminal() {
#ifdef _WIN32
    return _isatty(_fileno(stdin));
#else
    return isatty(fileno(stdin));
#endif
}

// The wallet's page gives the operator of an ML-DSA-44 node the lines `zbc-governance-vote - <parameter> <value>`,
// `zbc-fee-vote-commit - <vote hash>` and `zbc-fee-vote-reveal - ...` with the node's key in ZBC_KEY: the three votes read that
// variable beside ZBC_NODE_KEY.
inline bool secret_param_in_zbc_key(const std::string& json_key, uint32_t tx_type) {
    using TT = zoobc::TransactionType;
    return json_key == "node_privkey" && (tx_type == static_cast<uint32_t>(TT::SetConsensusParam) || tx_type == static_cast<uint32_t>(TT::FeeVoteCommitment) ||
                                          tx_type == static_cast<uint32_t>(TT::FeeVoteReveal));
}

inline void print_tool_usage(const ToolConfig& config, const char* program) {
    std::cout << config.name << std::endl;
    std::cout << std::string(config.name.length(), '=') << std::endl;
    std::cout << std::endl;
    std::cout << config.description << std::endl;
    std::cout << std::endl;
    std::cout << "Usage:" << std::endl;
    std::cout << "  " << program << " [options]";
    for (const auto& p : config.params) {
        if (p.required)
            std::cout << " <" << p.json_key << ">";
        else
            std::cout << " [" << p.json_key << "]";
    }
    // [fee] is consumed FIRST from the extra positionals for every command, whether or not it has a
    // recipient. Printing it only for recipient commands told everyone else that the next argument
    // was the api_url — so following this tool's own help put a URL where the fee is parsed, and the
    // tool aborted on it. Always show both, in the order they are actually read.
    std::cout << " [fee] [api_url]" << std::endl;
    std::cout << std::endl;
    std::cout << "Options:" << std::endl;
    std::cout << "  -v, --verbose         Verbose output (default is JSON)" << std::endl;
    std::cout << "  --json-input          Read parameters from JSON on stdin" << std::endl;
    std::cout << "  --chain <name>        Read the recipient as this chain: zbc, btc, eth, sol," << std::endl;
    std::cout << "                        dot, ada, xrp, trx, xtz. Detection is automatic; use this" << std::endl;
    std::cout << "                        only to force a reading." << std::endl;
    if (config.supports_multi_key) {
        std::cout << "  The sender's kind of account (default: ZBC_, an Ed25519 seed of 64 hex). One of:" << std::endl;
        std::cout << "  --eth                 Ethereum 0x... (a secp256k1 private key, 64 hex)" << std::endl;
        std::cout << "  --btc                 Bitcoin P2PKH 1... (a secp256k1 private key, 64 hex)" << std::endl;
        std::cout << "  --btc-p2sh            Bitcoin P2SH 3..., the single-key BIP49 form (a secp256k1 private key, 64 hex)" << std::endl;
        std::cout << "  --btc-segwit          Bitcoin P2WPKH bc1q... (a secp256k1 private key, 64 hex)" << std::endl;
        std::cout << "  --btc-taproot         Bitcoin Taproot bc1p..., BIP-86 key path (the internal secp256k1 private key, 64 hex)" << std::endl;
        std::cout << "  --sol                 Solana (an Ed25519 seed, 64 hex: the first half of a 64-byte Solana secret key)" << std::endl;
        std::cout << "  --dot                 Polkadot, sr25519 (the 32-byte mini-secret, 64 hex: Polkadot.js's raw seed)" << std::endl;
        std::cout << "  --ada                 Cardano addr1... (an Ed25519 seed, 64 hex, or a BIP32-Ed25519 extended key kL||kR, 128 hex)" << std::endl;
        std::cout << "  --xrp                 Ripple r... (a secp256k1 private key, 64 hex)" << std::endl;
        std::cout << "  --trx                 Tron T... (a secp256k1 private key, 64 hex)" << std::endl;
        std::cout << "  --xtz                 Tezos tz1... (an Ed25519 seed, 64 hex)" << std::endl;
        std::cout << "  --quantum             ZBQ_..., signs with Ed25519 and ML-DSA-44 (one secret, 64 hex: zbc-wallet-gen --quantum)" << std::endl;
    }
    if (config.takes_token)
        std::cout << "  --token <id>          The coin this transaction carries (default 0 = ZBC)" << std::endl;
    std::cout << "  --message <text>      Optional transaction message" << std::endl;
    std::cout << "  --encrypt             Encrypt --message to the recipient (ZBC only)" << std::endl;
    std::cout << "  --genesis <hex|v1>    Sign for this chain (its genesis block hash) without asking" << std::endl;
    std::cout << "                        the node; 'v1' = legacy unbound digest. Default: ask --api, and sign" << std::endl;
    std::cout << "                        only for a chain these tools know (" << known_chain_list() << ")." << std::endl;
    std::cout << "  --network <name>      Sign for the known chain of that name: the one ZBC_KNOWN_CHAINS says (on a server" << std::endl;
    std::cout << "                        with a node the installer sets it), else the one built into the tools. If the node" << std::endl;
    std::cout << "                        at --api answers and serves another chain, as after a restart of a test network," << std::endl;
    std::cout << "                        nothing is signed: use --genesis. Without an answer, or with --offline, the name" << std::endl;
    std::cout << "                        alone decides." << std::endl;
    std::cout << "  --escrow-approver <addr>   Escrow approver address" << std::endl;
    std::cout << "  --escrow-commission <n>    Escrow commission (atomic units)" << std::endl;
    std::cout << "  --escrow-timeout <n>       Escrow timeout as a FUTURE Unix timestamp (seconds), e.g. now+3600" << std::endl;
    std::cout << "  --escrow-instruction <s>   Escrow instruction" << std::endl;
    std::cout << "  --fee <n>             Transaction fee (default: what the node asks for this transaction, at least 5000000 =" << std::endl
              << "                        0.05 ZBC; above 500000000 = 5 ZBC nothing is signed without --fee; offline 5000000." << std::endl
              << "                        0 for whatever a node signs with its own key: a vote, a bridge vote, a release vote" << std::endl
              << "                        ZBCREL1:, an archive snapshot ZBCSNAP1:, a place's piece ZBCPLACE1:, an outside" << std::endl
              << "                        source's round; a registered node's check-in takes --fee 0. The release authority's" << std::endl
              << "                        opening ZBOPEN3: and guardian naming ZBGRD3: only at the price a node names)" << std::endl;
    std::cout << "  --survival <n>        Keep THIS transaction alive: a survival deposit in atomic units, sent" << std::endl;
    std::cout << "                        as transaction version 2 (rule survival_field). 0 or >= 10000000." << std::endl;
    std::cout << "                        Never refunded. Closing the record is a vote: every payer whose money on it" << std::endl;
    std::cout << "                        is not used up votes (CloseLongevity); when all have voted, the rest goes" << std::endl;
    std::cout << "                        to the longevity node pool." << std::endl;
    std::cout << "  --expiry <seconds>    How long a block may carry this transaction after its timestamp, instead" << std::endl;
    std::cout << "                        of the hour: sent as transaction version 3 (rule tx_expiry_field). 0..86400." << std::endl;
    for (const char* own : {"survival", "expiry"})
        for (const auto& p : config.params)
            if (p.json_key == own)
                std::cout << "                        In --json-input, \"" << own << "\" is this command's own field (" << p.name
                          << "); the transaction's is --" << own << "." << std::endl;
    std::cout << "  --api <url>           API endpoint (default: $ZBC_API, else http://localhost:8080)" << std::endl;
    std::cout << "  --timeout <s>         Bound for each wait on the node, seconds: to connect, to send, for the next part of" << std::endl;
    std::cout << "                        its answer (default: $ZBC_TIMEOUT, else 20; also --timeout-seconds). A command" << std::endl;
    std::cout << "                        makes several calls: the chain's identity, the price when no --fee is given, the" << std::endl;
    std::cout << "                        transaction itself." << std::endl;
    std::cout << "  --hex                 sign-message/verify-message: the message is hex bytes, not text" << std::endl;
    std::cout << "  --offline             Build, sign and hash, then print unsigned_bytes, digest, signature," << std::endl;
    std::cout << "                        transaction_bytes and transaction_hash and exit 0 without submitting." << std::endl;
    std::cout << "                        Nothing is asked of a node: --genesis <hex|v1> is required." << std::endl;
    std::cout << "  --timestamp <n>       Transaction timestamp, Unix seconds (default: now)." << std::endl;
    std::cout << "  --rule <rule>=on|off  Where a rule changes what is signed (multisig_participant_tag," << std::endl;
    std::cout << "                        registry_key_proof_of_possession, stored_file_owner_root, stored_file_size_bound," << std::endl;
    std::cout << "                        attest_fee_free_protocol_ids_only and, for an attestation of their ids, the rules that" << std::endl;
    std::cout << "                        make it a fee-free duty): its state at the block the transaction goes" << std::endl;
    std::cout << "                        into. Online the node says it (a contradicting --rule is refused); offline it" << std::endl;
    std::cout << "                        must be stated: nothing is guessed." << std::endl;
    std::cout << std::endl;
    std::cout << "Environment:" << std::endl;
    // ZBC_KEY stands in for the first parameter only when that is the sender key (parse_params).
    if (!config.params.empty() && config.params[0].json_key == "sender_privkey") {
        std::cout << "  ZBC_KEY               Sender private key (64 hex). Used when the key argument is omitted" << std::endl;
        std::cout << "                        or given as '-' (positional), or absent/'-' in stdin JSON. Left out only" << std::endl;
        std::cout << "                        when the first argument is not 64 characters (else: '-')." << std::endl;
    }
    if (!config.params.empty() && secret_param_in_zbc_key(config.params[0].json_key, config.tx_type)) {
        std::cout << "  ZBC_NODE_KEY, ZBC_KEY The node's key, its text with its type: read where the key argument is '@env' or left" << std::endl;
        std::cout << "                        empty; '-' reads ZBC_KEY, and standard input when it is not set. Both set and" << std::endl;
        std::cout << "                        different: refused." << std::endl;
    }
    std::cout << "  ZBC_API, ZBC_TIMEOUT  Defaults for --api and --timeout." << std::endl;
    std::cout << "  ZOOBC_GENESIS_HASH    Default for --genesis." << std::endl;
    std::cout << "  ZBC_KNOWN_CHAINS      More known chains: name=<64 hex>[,name=<64 hex>]. They come before the built-in ones." << std::endl;
    std::cout << std::endl;
    std::cout << "Exit codes:" << std::endl;
    std::cout << "  0 ok  1 internal  2 usage  3 node unreachable  4 insufficient balance  5 fee too low" << std::endl;
    std::cout << "  6 rejected by node  7 not found  8 timeout  9 node busy (5xx)  10 signature invalid" << std::endl;
    std::cout << "  JSON errors carry the same code as \"exit_code\" and its name as \"error_class\"." << std::endl;
    std::cout << "  A usage mistake (missing or bad argument, unknown option or command) is 2 in every tool." << std::endl;
    std::cout << std::endl;
    std::cout << "Parameters:" << std::endl;
    for (const auto& p : config.params) {
        std::cout << "  " << std::left << std::setw(22) << p.json_key << p.name << std::endl;
        if (!p.prompt.empty() && p.prompt != p.name) std::cout << "                          " << p.prompt << std::endl;   // how it is given
    }
    std::cout << std::endl;
    std::cout << "Modes:" << std::endl;
    std::cout << "  CLI args:     " << program << " <args...>" << std::endl;
    std::cout << "  JSON stdin:   echo '{...}' | " << program << " --json-input" << std::endl;
    std::cout << "  Interactive:  " << program << "  (no args, terminal stdin)" << std::endl;
    std::cout << std::endl;
}

// Read a line from stdin with prompt
inline std::string read_prompted(const std::string& prompt, const std::string& default_val = "") {
    std::string input;
    std::cout << "  " << prompt;
    if (!default_val.empty()) std::cout << " [" << default_val << "]";
    std::cout << ": ";
    std::getline(std::cin, input);
    if (input.empty() && !default_val.empty()) input = default_val;
    return input;
}

// The same with the terminal's echo off, for a private key (as the air-gap signer reads its key).
inline std::string read_secret_prompted(const std::string& prompt) {
    std::string input;
    std::cout << "  " << prompt << " (not shown): " << std::flush;
#ifndef _WIN32
    termios old{};
    const bool tty = ::isatty(STDIN_FILENO) && ::tcgetattr(STDIN_FILENO, &old) == 0;
    if (tty) { termios quiet = old; quiet.c_lflag &= ~static_cast<tcflag_t>(ECHO); ::tcsetattr(STDIN_FILENO, TCSANOW, &quiet); }
    std::getline(std::cin, input);
    if (tty) ::tcsetattr(STDIN_FILENO, TCSANOW, &old);
#else
    std::getline(std::cin, input);
#endif
    std::cout << std::endl;
    return input;
}

// Parse params from CLI args, JSON stdin, or interactive prompts
// --- whole-number fields (forum #188, overnight devnet test 2026-09-25) ---------------------------
// Amounts, counts, heights and times are integers of atomic units. std::stoll read "1.5" as 1,
// "1e3" as 1 and "12abc" as 12 without a word, and an overflow said only "stoll". These refuse
// anything but a plain non-negative decimal integer and name the field (usage error, exit 2).
// Ids keep parse_id_i64 (they may be negative).
inline uint64_t parse_whole_u64(const std::string& in, const std::string& field, uint64_t max = UINT64_MAX) {
    auto refuse = [&](const std::string& why) -> std::runtime_error {
        pending_exit_code() = exit_code::USAGE; last_exit_code() = exit_code::USAGE;
        return std::runtime_error(field + " " + why);
    };
    std::string s = in;
    while (!s.empty() && (s.front() == ' ' || s.front() == '\t')) s.erase(s.begin());
    while (!s.empty() && (s.back() == ' ' || s.back() == '\t')) s.pop_back();
    if (s.empty()) throw refuse("is empty");
    if (s[0] == '-') throw refuse("must not be negative, got: " + in);
    if (s[0] == '+') s.erase(s.begin());
    if (s.empty()) throw refuse("is not a number: " + in);
    for (char c : s)
        if (c < '0' || c > '9')
            throw refuse("must be a whole number of atomic units (no decimal point, exponent or suffix), got: " + in);
    uint64_t v = 0;
    for (char c : s) {
        const uint64_t d = static_cast<uint64_t>(c - '0');
        // d > max first: max - d would wrap and let a single digit above a maximum below 9 through.
        if (d > max || v > (max - d) / 10) throw refuse("is out of range (at most " + std::to_string(max) + "), got: " + in);
        v = v * 10 + d;
    }
    return v;
}
inline int64_t parse_whole_i64(const std::string& in, const std::string& field) {
    return static_cast<int64_t>(parse_whole_u64(in, field, static_cast<uint64_t>(INT64_MAX)));
}
// The same for a stdin JSON value: a JSON integer or a decimal string, never a JSON fraction (1.5 was cut to 1, 1e8
// as text was read as 1).
inline int64_t json_whole_i64(const json& v, const std::string& field) {
    if (v.is_number_integer() && !(v.is_number_unsigned() && v.get<uint64_t>() > static_cast<uint64_t>(INT64_MAX)))
        return parse_whole_i64(std::to_string(v.get<int64_t>()), field);
    if (v.is_string()) return parse_whole_i64(v.get<std::string>(), field);
    pending_exit_code() = exit_code::USAGE; last_exit_code() = exit_code::USAGE;
    throw std::runtime_error(field + " must be a whole number of atomic units (a JSON integer or a decimal string), got: " + v.dump());
}
// The json_key of each positional value of the tool being run (parse_params records it), so a
// builder can name the field it refuses without carrying the ParamDef list around.
inline std::vector<std::string>& param_keys() { static std::vector<std::string> k; return k; }
inline int64_t whole_param(const std::vector<std::string>& values, size_t i) {
    const std::string field = i < param_keys().size() ? param_keys()[i] : ("parameter " + std::to_string(i));
    return parse_whole_i64(values.at(i), field);
}

// The private keys a transaction tool takes besides the sender's (the registered key that signs a gateway's or a relay's
// registration, the new key of a node-key rotation) never come from the command line, where the process list and the
// shell history show them: from an environment variable (its place on the command line left empty or written @env; the
// new key of a rotation only as @env),
// from stdin ("-", read with the echo off at a terminal), from --json-input, or typed at the prompt. The environment
// variable of each; nullptr for any other parameter.
inline const char* secret_param_env(const std::string& json_key, uint32_t tx_type) {
    using TT = zoobc::TransactionType;
    if (json_key == "gateway_privkey" && tx_type == static_cast<uint32_t>(TT::RegisterGateway)) return "ZBC_REGISTERED_KEY";
    if (json_key == "relay_privkey" && tx_type == static_cast<uint32_t>(TT::RegisterRelay)) return "ZBC_REGISTERED_KEY";
    if (json_key == "new_node_privkey" && tx_type == static_cast<uint32_t>(TT::NodeRegistrationUpdate)) return "ZBC_NEW_NODE_KEY";
    if (json_key == "registered_privkey") return "ZBC_REGISTERED_KEY";   // zbc-cli registration-proof
    // The node's own key (tools/node_commands.h): the four node commands, the votes, a queued node's attendance.
    if (json_key == "node_privkey") return "ZBC_NODE_KEY";
    // A voucher's QR text holds its claim key's seed: whoever reads it takes the voucher (zbc-cli voucher-claim).
    if (json_key == "voucher_qr" && tx_type == static_cast<uint32_t>(TT::ClaimVoucher)) return "ZBC_VOUCHER";
    return nullptr;
}

// What the environment gives for a secret parameter, empty when nothing. *differ when its two variables hold two keys.
inline std::string secret_param_from_env(const std::string& json_key, uint32_t tx_type, bool* differ) {
    auto read = [](const char* name) {
        const char* e = name ? std::getenv(name) : nullptr;
        std::string v = e ? e : "";
        while (!v.empty() && std::isspace(static_cast<unsigned char>(v.back()))) v.pop_back();
        return v;
    };
    const std::string own = read(secret_param_env(json_key, tx_type)), shared = secret_param_in_zbc_key(json_key, tx_type) ? read("ZBC_KEY") : std::string();
    *differ = !own.empty() && !shared.empty() && own != shared;
    return own.empty() ? shared : own;
}

// What is wrong with the object of --json-input; empty when nothing is. Every member is read or refused, never passed over: an "escrow"
// that was a text left a payment without its escrow, "offline": "true" sent what was to be made offline, "encrypt": true (an option, not a
// member) put a message on the chain in plain text. A parameter is a text or a whole number of 64 bits: a list, an object or a fraction
// is written differently by every JSON library, and what is signed must be the same from every tool.
inline std::string json_members_fault(const json& j, const ToolConfig& config) {
    static const std::set<std::string> numbers{"fee", "survival", "expiry", "timeout_seconds", "timestamp"}, switches{"offline", "hex", "verbose"},
                                       texts{"api_url", "message"};
    const auto got = [](const json& v) { return ", got: " + (v.is_object() ? "an object" : v.is_array() ? "a list" : v.is_string() ? "a text" : v.dump()); };
    for (const auto& [name, v] : j.items()) {
        if (std::any_of(config.params.begin(), config.params.end(), [&n = name](const ParamDef& p) { return p.json_key == n; })) {
            if (!v.is_string() && !v.is_number_integer()) return name + " must be a whole number or a text (in quotes)" + got(v);
        } else if (switches.count(name)) {
            if (!v.is_boolean()) return name + " must be true or false" + got(v);
        } else if (texts.count(name)) {
            if (!v.is_string()) return name + " must be a text (in quotes)" + got(v);
        } else if (name == "escrow") {
            if (!v.is_object()) return "escrow must be an object with approver, commission, timeout and instruction" + got(v);
            for (const auto& [part, x] : v.items()) {
                if (part == "approver" || part == "instruction") {
                    if (!x.is_string()) return "escrow." + part + " must be a text (in quotes)" + got(x);
                } else if (part != "commission" && part != "timeout") {
                    return "unknown field in the JSON: escrow." + part;
                }
            }
        } else if (!numbers.count(name) && !(name == "token_id" && config.takes_token)) {
            return "unknown field in the JSON: " + name + " (an option such as --encrypt, --chain or --genesis is typed on the command line)";
        }
    }
    return {};
}

// What the JSON says counts as typed, not only how it is written: "\u0063" in the middle of a key is the character c.
inline void note_typed_json(const json& v) {
    if (v.is_string()) note_typed(v.get<std::string>());
    if (!v.is_structured()) return;
    for (const auto& [name, x] : v.items()) {
        if (v.is_object()) note_typed(name);
        note_typed_json(x);
    }
}

inline int parse_params(const ToolConfig& config, int argc, char* argv[], ParsedParams& out,
                        const std::function<void(const std::string&)>& emit_error) {
    // A node's fee-free duty (an event attestation such as the release-veto vote, a governance or fee vote, a
    // storage proof, an equivocation report) declares exactly zero on every 0.5.8 chain (rule duty_fee_free, D14):
    // the 0.05 ZBC every other transaction starts from was refused (f2). A queue attendance is priced by its sender
    // (a queued node's pays the minimum from its stake; a registered node's check-in declares 0 and is sent by the
    // node itself), so it keeps the default. A given fee wins.
    if (zoobc::IsFeeFreeDutyType(static_cast<zoobc::TransactionType>(config.tx_type))) out.fee = 0;
    note_typed(argc, argv);
    param_keys().clear();
    for (const auto& pd : config.params) param_keys().push_back(pd.json_key);
    bool json_input = false;
    bool values_from_argv = false;   // the parameters were read from the command line (not JSON, not the prompt)
    std::vector<std::string> positional;
    bool escrow_commission_set = false;
    bool escrow_timeout_set = false;
    bool api_set = false;
    bool fee_set = false;

    // Parse CLI flags
    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "-v" || arg == "--verbose") {
            out.json_output = false;
        } else if (arg == "--json") {
            out.json_output = true;
        } else if (arg == "--chain") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--chain requires a value");
            out.chain = argv[++i];
        } else if (arg == "--json-input") {
            json_input = true;
        } else if (arg == "--eth" && config.supports_multi_key) {
            out.sender_type = KeyType::ETH;
        } else if (arg == "--btc" && config.supports_multi_key) {
            out.sender_type = KeyType::BTC;
        } else if (config.supports_multi_key && (arg == "--btc-p2sh" || arg == "--btc-segwit" || arg == "--btc-taproot" ||
                                                 arg == "--sol" || arg == "--dot" || arg == "--ada" || arg == "--xrp" ||
                                                 arg == "--trx" || arg == "--xtz" || arg == "--quantum")) {
            out.sender_type = arg == "--btc-p2sh" ? KeyType::BTC_P2SH : arg == "--btc-segwit" ? KeyType::BTC_P2WPKH
                            : arg == "--btc-taproot" ? KeyType::BTC_P2TR : arg == "--sol" ? KeyType::SOL
                            : arg == "--dot" ? KeyType::DOT : arg == "--ada" ? KeyType::ADA : arg == "--xrp" ? KeyType::XRP
                            : arg == "--trx" ? KeyType::TRX : arg == "--quantum" ? KeyType::QUANTUM : KeyType::XTZ;
        } else if (arg == "--encrypt") {
            out.encrypt_message = true;
        } else if (arg == "--hex") {
            out.hex_input = true;
        } else if (arg == "--message") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--message requires a value");
            out.message_text = argv[++i];
        } else if (arg == "--fee") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--fee requires a value");
            try { out.fee = parse_whole_i64(argv[++i], "--fee"); fee_set = true; out.fee_given = true; }
            catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
        } else if (arg == "--survival") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--survival requires a value");
            try { out.survival = parse_whole_i64(argv[++i], "--survival"); }
            catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
        } else if (arg == "--expiry") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--expiry requires a value");
            try { out.expiry = static_cast<uint32_t>(parse_whole_u64(argv[++i], "--expiry (seconds, at most 86400)", 86400)); }
            catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
        } else if (arg == "--api") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--api requires a value");
            out.api_url = argv[++i];
            api_set = true;
        } else if (arg == "--timeout" || arg == "--timeout-seconds") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, arg + " requires a value (seconds)");
            try { http_timeout_seconds() = static_cast<int>(parse_whole_u64(argv[++i], arg + " (seconds)", HTTP_TIMEOUT_MOST)); }
            catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
            if (http_timeout_seconds() <= 0) return fail(emit_error, exit_code::USAGE, arg + " must be > 0");
        } else if (arg == "--genesis") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--genesis requires a value");
            if (!out.genesis_hex.empty()) return fail(emit_error, exit_code::USAGE, "the chain is named twice (--genesis and --network): give it once");
            out.genesis_hex = argv[++i];
        } else if (arg == "--network") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--network requires a chain name");
            const std::string name = argv[++i];
            bool two = false;
            const std::string hex = chain_named(name, &two);
            if (two) return fail(emit_error, exit_code::USAGE, "--network " + name + ": ZBC_KNOWN_CHAINS gives this name to two chains; name the chain with --genesis <hex>");
            if (hex.empty()) return fail(emit_error, exit_code::USAGE, "--network " + name + ": not a chain these tools know (" + known_chain_list() + ")");
            if (!out.genesis_hex.empty()) return fail(emit_error, exit_code::USAGE, "the chain is named twice (--genesis and --network): give it once");
            out.genesis_hex = hex;
            network_option() = name;
        } else if (arg == "--escrow-approver") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--escrow-approver requires a value");
            out.escrow.approver = argv[++i];
        } else if (arg == "--escrow-commission") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--escrow-commission requires a value");
            try { out.escrow.commission = parse_whole_i64(argv[++i], "--escrow-commission"); }
            catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
            escrow_commission_set = true;
        } else if (arg == "--escrow-timeout") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--escrow-timeout requires a value");
            try { out.escrow.timeout = parse_whole_i64(argv[++i], "--escrow-timeout (a Unix timestamp in seconds)"); }
            catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
            escrow_timeout_set = true;
        } else if (arg == "--escrow-instruction") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--escrow-instruction requires a value");
            out.escrow.instruction = argv[++i];
        } else if (arg == "--token") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--token requires a value");
            if (!config.takes_token)
                return fail(emit_error, exit_code::USAGE, "--token: " + config.name + " does not read a token (it would send ZBC); "
                            "use zbc-cli transfer-token / transfer-token-batch for a token, or liquid-payment to stream one");
            try { out.token_id = parse_id_i64(argv[++i], "--token"); out.token_given = true; }
            catch (const std::exception&) { return fail(emit_error, exit_code::USAGE, "--token must be a decimal token id"); }
        } else if (arg == "--offline") {
            out.offline = true;
            offline_run() = true;   // nothing below opens a connection (with_api_client)
        } else if (arg == "--rule") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--rule requires <rule>=on or <rule>=off");
            const std::string v = argv[++i];
            const auto eq = v.find('=');
            const std::string name = eq == std::string::npos ? std::string() : v.substr(0, eq);
            const std::string state = eq == std::string::npos ? std::string() : v.substr(eq + 1);
            if (name.empty() || name.find_first_not_of("abcdefghijklmnopqrstuvwxyz0123456789_") != std::string::npos || (state != "on" && state != "off"))
                return fail(emit_error, exit_code::USAGE, "--rule takes <rule>=on or <rule>=off (that rule's state at the block the transaction goes into), got: " + v);
            if (out.rule_forms.count(name)) return fail(emit_error, exit_code::USAGE, "--rule " + name + " is given twice");
            out.rule_forms[name] = state == "on";
        } else if (arg == "--timestamp") {
            if (i + 1 >= argc) return fail(emit_error, exit_code::USAGE, "--timestamp requires a value (Unix seconds)");
            const std::string ts_arg = argv[++i];
            try { out.timestamp = parse_whole_i64(ts_arg, "--timestamp (Unix seconds)"); }
            catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
            if (out.timestamp <= 0) return fail(emit_error, exit_code::USAGE, "--timestamp must be > 0");
        } else if (arg == "--help" || arg == "-h") {
            print_tool_usage(config, argv[0]);
            return -1;  // Signal help printed, exit 0
        } else if (arg.size() > 1 && arg[0] == '-' && !std::isdigit((unsigned char)arg[1]) && arg[1] != '.') {
            // A leading '-' followed by a non-digit is an option; '-<digit>' is a negative number
            // (e.g. a hash-derived token_id / tx_id, which is a signed int64 and often negative).
            // A bare '-' is the "take the key from ZBC_KEY" placeholder and stays positional.
            return fail(emit_error, exit_code::USAGE, "Unknown option: " + arg);
        } else {
            // Whatever the argument is for: a node's key text is a secret, and here everybody on the machine reads it.
            if (is_node_key_text(arg))
                return fail(emit_error, exit_code::USAGE, "a node's key is never given on the command line, where the process list and the shell "
                            "history show it: put it in a file and give @<file>, pass - to read it from stdin, give it in --json-input, "
                            "or put it in ZBC_NODE_KEY (ZBC_NEW_NODE_KEY for the new key of a key change) and give @env");
            positional.push_back(arg);
        }
    }

    // Environment default (the flag wins): ZBC_API for the endpoint. ZBC_TIMEOUT: default_http_timeout.
    if (!api_set) {
        if (const char* env_api = std::getenv("ZBC_API"); env_api && *env_api) out.api_url = env_api;
    }
    // ZBC_KEY: the sender key without putting it in argv (visible in `ps`) or in a file. It applies
    // only to commands whose first parameter is the sender key, never to e.g. verify-message.
    const bool key_is_first = !config.params.empty() && config.params[0].json_key == "sender_privkey";
    const char* env_key_c = key_is_first ? std::getenv("ZBC_KEY") : nullptr;
    const std::string env_key = (env_key_c && *env_key_c) ? std::string(env_key_c) : std::string();
    auto is_key_placeholder = [](const std::string& s) { return s == "-" || s == "@env" || s == "env:ZBC_KEY"; };

    out.values.resize(config.params.size());

    // A command whose parameters are all optional (zbc-cli storage duty [--node ...]) reads stdin only with --json-input:
    // run from cron or ssh without a terminal it has nothing to read (SC-READING L1).
    const bool needs_input = std::any_of(config.params.begin(), config.params.end(), [](const ParamDef& p) { return p.required; });
    if (json_input || (!is_stdin_terminal() && positional.empty() && needs_input)) {
        // JSON input mode: read JSON from stdin
        std::string json_str;
        std::string line;
        while (std::getline(std::cin, line)) {
            json_str += line;
        }
        if (json_str.empty()) return fail(emit_error, exit_code::USAGE, "No JSON input received on stdin");
        note_typed(json_str);
        auto j = json::parse(json_str, nullptr, false);
        if (!j.is_object()) return fail(emit_error, exit_code::USAGE, "Invalid JSON input");
        note_typed_json(j);
        if (const std::string why = json_members_fault(j, config); !why.empty()) return fail(emit_error, exit_code::USAGE, why);

        for (size_t i = 0; i < config.params.size(); i++) {
            const auto& p = config.params[i];
            if (j.contains(p.json_key)) {
                if (j[p.json_key].is_string())
                    out.values[i] = j[p.json_key].get<std::string>();
                else
                    out.values[i] = j[p.json_key].dump();
            } else if (!p.default_value.empty()) {
                out.values[i] = p.default_value;
            } else if (i == 0 && key_is_first && !env_key.empty()) {
                out.values[i] = env_key;  // sender_privkey omitted: ZBC_KEY supplies it
            } else if (const char* env = secret_param_env(p.json_key, config.tx_type); p.required && !(env && (std::getenv(env) || (secret_param_in_zbc_key(p.json_key, config.tx_type) && std::getenv("ZBC_KEY"))))) {
                return fail(emit_error, exit_code::USAGE, "Missing required field: " + p.json_key);
            }
            if (i == 0 && key_is_first && is_key_placeholder(out.values[i])) {
                if (env_key.empty()) return fail(emit_error, exit_code::USAGE, "sender_privkey is '-' but ZBC_KEY is not set");
                out.values[i] = env_key;
            }
        }
        // A key the command declares as one of its own fields is that field and nothing else: issue-token's "survival"
        // is the token's persistence and order-place's "expiry" the order's, and read again here as the transaction's
        // own survival and expiry it paid the survival twice and refused an order's real expiry (or signed an order
        // already expired). The transaction's own value then comes from --survival / --expiry, as in the positional form.
        auto shared = [&](const char* key) {
            if (!j.contains(key)) return false;
            for (const auto& p : config.params) if (p.json_key == key) return false;
            return true;
        };
        try {
            if (shared("fee")) { out.fee = json_whole_i64(j["fee"], "fee"); out.fee_given = true; }
            if (shared("survival")) out.survival = json_whole_i64(j["survival"], "survival");
            if (shared("expiry")) {
                const int64_t e = json_whole_i64(j["expiry"], "expiry");
                if (e > 86400) return fail(emit_error, exit_code::USAGE, "expiry must be between 0 and 86400 seconds");
                out.expiry = static_cast<uint32_t>(e);
            }
            if (shared("timeout_seconds")) {
                const int64_t t = json_whole_i64(j["timeout_seconds"], "timeout_seconds");
                if (t <= 0 || t > 86400) return fail(emit_error, exit_code::USAGE, "timeout_seconds must be 1 .. 86400");
                http_timeout_seconds() = static_cast<int>(t);
            }
            if (shared("timestamp")) {
                out.timestamp = json_whole_i64(j["timestamp"], "timestamp");
                if (out.timestamp <= 0) return fail(emit_error, exit_code::USAGE, "timestamp must be > 0");
            }
            if (shared("token_id")) {   // what --token says, for a program that has no such field
                const int64_t t = parse_id_i64(j["token_id"].is_string() ? j["token_id"].get<std::string>() : j["token_id"].dump(), "token_id");
                if (out.token_given && out.token_id != t) return fail(emit_error, exit_code::USAGE, "token_id and --token disagree; give it once");
                out.token_id = t;
            }
        } catch (const std::exception& e) {
            return fail(emit_error, exit_code::USAGE, e.what());
        }
        if (shared("offline")) out.offline = out.offline || j["offline"].get<bool>();   // a typed --offline is never taken back
        if (out.offline) offline_run() = true;
        if (shared("api_url")) out.api_url = j["api_url"].get<std::string>();
        if (shared("message")) out.message_text = j["message"].get<std::string>();
        if (shared("hex")) out.hex_input = out.hex_input || j["hex"].get<bool>();
        if (shared("verbose") && j["verbose"].get<bool>()) out.json_output = false;
        // Escrow from JSON
        if (shared("escrow")) {
            escrow_commission_set = true;   // an escrow was asked for: without an approver it is refused below, never a plain payment
            auto& ej = j["escrow"];
            // commission/timeout accept a JSON number OR a decimal string, like `fee`, `timestamp`
            // and every per-command amount. A caller that stringifies all integers to stay clear of
            // JavaScript's 2^53 limit sends strings everywhere; before this these two threw an
            // UNCAUGHT nlohmann type_error, which aborted the process (exit 134, core dumped)
            // instead of producing a usage error. Reported by the StarTasks integration 2026-09-17.
            try {
                if (ej.contains("approver")) out.escrow.approver = ej["approver"].get<std::string>();
                if (ej.contains("commission")) out.escrow.commission = json_whole_i64(ej["commission"], "escrow.commission");
                if (ej.contains("timeout")) out.escrow.timeout = json_whole_i64(ej["timeout"], "escrow.timeout");
                if (ej.contains("instruction")) out.escrow.instruction = ej["instruction"].get<std::string>();
            } catch (const std::exception& e) {
                return fail(emit_error, exit_code::USAGE,
                            std::string(e.what()) + " (escrow.commission / escrow.timeout are whole numbers, "
                            "escrow.approver / escrow.instruction strings)");
            }
        }

    } else if (positional.empty() && is_stdin_terminal()) {
        // Interactive mode
        std::cout << config.name << std::endl;
        std::cout << std::string(config.name.length(), '=') << std::endl;
        std::cout << std::endl;

        for (size_t i = 0; i < config.params.size(); i++) {
            const auto& p = config.params[i];
            // A private key, or any parameter the command line refuses as a secret (secret_param_env: a voucher's QR text),
            // is read with echo off (it stayed on screen and in the scrollback); ZBC_KEY, when set, is the sender key and is
            // not asked for.
            const bool secret = (p.json_key.size() >= 7 && p.json_key.compare(p.json_key.size() - 7, 7, "privkey") == 0) ||
                                secret_param_env(p.json_key, config.tx_type) != nullptr;
            if (i == 0 && key_is_first && !env_key.empty()) { out.values[i] = env_key; continue; }
            out.values[i] = secret ? read_secret_prompted(p.prompt) : read_prompted(p.prompt, p.default_value);
            if (out.values[i].empty() && p.required)
                return fail(emit_error, exit_code::USAGE, "Required parameter: " + p.name);
        }

        try {
            const std::string fee_shown = std::to_string(out.fee);
            std::string fee_str = read_prompted("Transaction fee (atomic units)", fee_shown);
            if (!fee_str.empty()) out.fee = parse_whole_i64(fee_str, "fee");
            if (!fee_str.empty() && fee_str != fee_shown) out.fee_given = true;   // the default shown, accepted, is not a choice
            out.api_url = read_prompted("API URL", api_set ? out.api_url : "http://localhost:8080");
            out.message_text = read_prompted("Message (optional)", "");

            std::string escrow_choice = read_prompted("Use escrow? (y/N)", "N");
            if (escrow_choice == "y" || escrow_choice == "Y") {
                out.escrow.approver = read_prompted("Escrow approver address");
                out.escrow.commission = parse_whole_i64(read_prompted("Escrow commission", "0"), "escrow commission");
                escrow_commission_set = true;
                out.escrow.timeout = parse_whole_i64(read_prompted("Escrow timeout (future Unix timestamp, seconds)"), "escrow timeout");
                escrow_timeout_set = true;
                out.escrow.instruction = read_prompted("Escrow instruction (optional)", "");
            }
        } catch (const std::exception& e) {
            return fail(emit_error, exit_code::USAGE, e.what());
        }
        out.json_output = false;  // Interactive mode defaults to verbose

    } else {
        // CLI positional mode.
        //
        // ZBC_KEY: the key may be left out of argv entirely. When the env var is set and one fewer
        // positional than the command's required count was given, the key is taken from the env and
        // the positionals shift right by one. An explicit '-' (or '@env') in the key position always
        // means "from ZBC_KEY", regardless of how many positionals follow — use that form in scripts
        // that also pass the optional trailing [fee] [api_url].
        //
        // Never when the first positional is 64 hex characters (an optional 0x in front): that is a
        // key typed by hand with a later argument missing (ZBC_KEY exported, an empty $RECIPIENT),
        // and the shift would make the typed seed the recipient or the body and publish it on chain
        // (security review 2026-11-07, H-2). Refused; '-' is the way to use ZBC_KEY in front of a
        // 64-hex argument.
        if (key_is_first) {
            size_t required = 0;
            for (const auto& p : config.params) if (p.required && p.default_value.empty()) required++;
            if (!positional.empty() && is_key_placeholder(positional[0])) {
                if (env_key.empty()) return fail(emit_error, exit_code::USAGE, "key argument is '-' but ZBC_KEY is not set");
                positional[0] = env_key;
            } else if (!env_key.empty() && positional.size() + 1 == required) {
                if (looks_like_typed_key(positional[0]))
                    return fail(emit_error, exit_code::USAGE,
                                "ZBC_KEY is set and the first argument looks like a private key: give the key one way "
                                "(the key argument, or '-' to take it from ZBC_KEY)");
                positional.insert(positional.begin(), env_key);
            }
        }
        values_from_argv = true;
        for (size_t i = 0; i < config.params.size(); i++) {
            if (i < positional.size()) {
                out.values[i] = positional[i];
            } else if (!config.params[i].default_value.empty()) {
                out.values[i] = config.params[i].default_value;
            } else if (config.params[i].required) {
                return fail(emit_error, exit_code::USAGE, "Missing required argument: " + config.params[i].name +
                            (i == 0 && key_is_first ? " (pass it, or set ZBC_KEY)" : ""));
            }
        }

        // Extra positional args: fee, api_url (after tool-specific params). A trailing positional
        // used to override an explicit --fee / --api without a word (`send-zbc ... 1 777777777 --fee
        // 5000000` signed fee 777777777; a sixth positional became the node URL), and a liquid
        // payment's token id given positionally became the fee (overnight test 2026-09-25).
        size_t extra_start = config.params.size();
        if (extra_start + 2 < positional.size())
            return fail(emit_error, exit_code::USAGE,
                        "Unexpected extra argument \"" + positional[extra_start + 2] + "\": this command takes " +
                        std::to_string(config.params.size()) + " arguments, then optionally [fee] [api_url]");
        if (extra_start < positional.size() && fee_set)
            return fail(emit_error, exit_code::USAGE,
                        "The fee is given twice (--fee and the positional \"" + positional[extra_start] +
                        "\"); give it once. If that value was meant as another field, this command does not take it.");
        if (extra_start + 1 < positional.size() && api_set)
            return fail(emit_error, exit_code::USAGE,
                        "The node URL is given twice (--api and the positional \"" + positional[extra_start + 1] + "\"); give it once.");
        if (extra_start < positional.size()) {
            // An unguarded stoll here aborted the process with a bare
            // "terminate called after throwing an instance of 'std::invalid_argument'"
            // whenever this argument was not a number — which is what happens when someone passes
            // an api_url positionally, the very thing the usage line used to invite. A CLI must
            // explain a bad argument, not die on it.
            const std::string& fee_arg = positional[extra_start];
            try {
                out.fee = parse_whole_i64(fee_arg, "fee"); out.fee_given = true;
            } catch (const std::exception&) {
                return fail(emit_error, exit_code::USAGE,
                            "Fee must be a whole number of atomic units, got \"" + fee_arg +
                            "\". The API endpoint is passed with --api URL, not as a positional argument.");
            }
        }
        if (extra_start + 1 < positional.size()) {
            out.api_url = positional[extra_start + 1];
        }
    }

    for (size_t i = 0; i < config.params.size() && i < out.values.size(); ++i) {
        const std::string& key = config.params[i].json_key;
        const char* env = secret_param_env(key, config.tx_type);
        std::string& v = out.values[i];
        const bool zbc_key_too = secret_param_in_zbc_key(key, config.tx_type);
        if (zbc_key_too && v == "-") if (const char* e = std::getenv("ZBC_KEY"); e && *e) v = "@env";   // as '-' is ZBC_KEY for a sender's key
        const std::string env_names = env ? std::string(env) + (zbc_key_too ? " or ZBC_KEY" : "") : std::string();
        bool differ = false;
        const std::string from_env = env && (v == "@env" || v.empty()) ? secret_param_from_env(key, config.tx_type, &differ) : std::string();
        if (differ)
            return fail(emit_error, exit_code::USAGE, "ZBC_KEY and " + std::string(env) + " are both set and differ: nothing was signed. Unset the one that is not this "
                        "node's key, or give @<file> (a key file or node.conf)");
        // The owner's key of the single tools (zbc-node-register, zbc-gateway-register and their like): '-' reads it from
        // stdin as it reads the keys above; it has no environment variable of its own.
        if (!env && !(key == "owner_privkey" && v == "-")) continue;
        if (v == "-") {
            if (is_stdin_terminal()) v = read_secret_prompted(config.params[i].prompt);
            else std::getline(std::cin, v);
            while (!v.empty() && (v.back() == '\r' || v.back() == ' ' || v.back() == '\t')) v.pop_back();
            if (v.empty()) return fail(emit_error, exit_code::USAGE, key + " is '-' but nothing was read from stdin");
        } else if (v == "@env") {
            if (from_env.empty()) return fail(emit_error, exit_code::USAGE, key + " is @env but " + env_names + " is not set");
            v = from_env;
        } else if (!v.empty() && values_from_argv) {
            // A node's name, its proof line and the name of a file hold no secret.
            const bool node_arg = key == "node_privkey" || key == "new_node_privkey";
            if (!(node_arg && (zoobc::crypto::ZoobcAddress::IsFormatted(v, "ZNK") || is_node_proof(v) || (v.size() > 1 && v[0] == '@'))))
                return fail(emit_error, exit_code::USAGE,
                            key + " is a private key: it is never given on the command line, where the process list and the shell "
                            "history show it; " + (node_arg ? "name a node by its ZNK_ name, never by bare digits, or give @<file> (a key file or node.conf), " : "") + "set " + env_names +
                            (key == "new_node_privkey" ? " (and give @env in its place)" : " (and give @env, or nothing, in its place)") +
                            ", pass - to read it from stdin, or give it in --json-input");
        } else if (v.empty()) {
            const bool set = !from_env.empty();
            // Naming no new key is a change of the stake: the variable, left set by an earlier key change, never makes it a
            // change of the key, which cannot be taken back (a replaced key is never used again).
            if (set && key == "new_node_privkey")
                return fail(emit_error, exit_code::USAGE, "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the "
                            "node's key, or unset the variable to change the stake only");
            if (set) v = from_env;
        }
        if (v.empty() && config.params[i].required)
            return fail(emit_error, exit_code::USAGE, key + " is required: set " + env_names + ", pass - to read it from stdin, or give it in --json-input");
    }

    // ZOOBC_GENESIS_HASH stands in for --genesis: another chain than the one --network names is a chain named twice.
    if (const char* g = std::getenv("ZOOBC_GENESIS_HASH"); g && *g && !network_option().empty()) {
        std::string said = g;
        std::transform(said.begin(), said.end(), said.begin(), [](unsigned char c) { return std::tolower(c); });
        if (said != out.genesis_hex)
            return fail(emit_error, exit_code::USAGE, "ZOOBC_GENESIS_HASH is set and names another chain than --network " + network_option() + " (" +
                        out.genesis_hex + "): unset it, or give --genesis <hex> instead of --network");
    }

    // --offline must never touch a node, so the chain it signs for has to be named up front.
    if (out.offline && out.genesis_hex.empty()) {
        const char* env_g = std::getenv("ZOOBC_GENESIS_HASH");
        if (!env_g || !*env_g)
            return fail(emit_error, exit_code::USAGE,
                        "--offline needs --genesis <hex|v1> (or ZOOBC_GENESIS_HASH): nothing is asked of a node");
    }

    // The node's URL is read once, by the one parser (REP2-70 part 5); a URL it refuses stops here, before anything is asked.
    if (const std::string why = api_that_may_be_a_key(out.api_url); !why.empty()) return fail(emit_error, exit_code::USAGE, why);
    if (!out.offline) {
        zoobc::tools::NodeUrl n;
        std::string why;
        if (!zoobc::tools::ParseNodeUrl(out.api_url, n, why)) return fail(emit_error, exit_code::USAGE, "--api: " + why);
    }

    // Validate escrow
    out.escrow.active = !out.escrow.approver.empty() || escrow_commission_set ||
                        escrow_timeout_set || !out.escrow.instruction.empty();
    if (out.escrow.active) {
        if (out.escrow.approver.empty()) return fail(emit_error, exit_code::USAGE, "Escrow requires --escrow-approver");
        if (out.escrow.timeout <= 0) return fail(emit_error, exit_code::USAGE, "Escrow requires --escrow-timeout > 0");
        if (out.escrow.commission < 0) return fail(emit_error, exit_code::USAGE, "Escrow commission cannot be negative");
    }

    return 0;
}

// ============================================================================
// Output helpers
// ============================================================================

inline void emit_error_json(const std::string& message) {
    const int code = pending_exit_code() ? pending_exit_code() : exit_code::INTERNAL;
    pending_exit_code() = 0;
    json result = {{"success", false}, {"error", without_typed_keys(message)},
                   {"exit_code", code}, {"error_class", exit_code::name(code)}};
    // dump() escapes control bytes; replace keeps a message with invalid UTF-8 (a file's bytes) from throwing
    std::cout << result.dump(-1, ' ', false, json::error_handler_t::replace) << std::endl;
}

inline void emit_error_verbose(const std::string& message) {
    std::cerr << "Error: " << escape_text(without_typed_keys(message), true) << std::endl;   // the message may quote a file's text
}

// Create an emit_error function based on json_output flag
inline std::function<void(const std::string&)> make_emitter(bool json_output) {
    if (json_output) return emit_error_json;
    return emit_error_verbose;
}

// ============================================================================
// Build JSON payload for submission
// ============================================================================

// A bare 32-byte ZBC public key as its typed account (00000000 || key); anything else unchanged.
inline std::vector<uint8_t> typed_account(const std::vector<uint8_t>& a) {
    if (!TransactionUtil::IsBareLegacyKey(a)) return a;
    std::vector<uint8_t> t = {0, 0, 0, 0};
    t.insert(t.end(), a.begin(), a.end());
    return t;
}

inline std::string build_json_payload(
    int32_t version,
    int64_t timestamp,
    const std::vector<uint8_t>& sender_pubkey,
    const std::vector<uint8_t>& recipient_pubkey,  // Just pubkey, no type prefix
    uint32_t tx_type,
    int64_t fee,
    const std::vector<uint8_t>& body_bytes,
    const std::vector<uint8_t>& signature,
    const std::vector<uint8_t>& message_bytes,
    const json& escrow_json,
    int64_t survival = 0,
    uint32_t expiry = 0) {

    // 0.6.0 (rule typed_accounts_only): an account is typed. The node refuses a bare 32-byte key as a sender or a
    // recipient ("accounts are typed: a bare 32-byte key is not an account on this chain"), so a bare ZBC public key
    // is sent as the ZBC account 00000000 || key, the bytes the signature covers. Typed addresses go as they are.
    json tx_json = {
        {"version", version},
        {"timestamp", timestamp},
        {"sender_account_address", bytes_to_hex(typed_account(sender_pubkey))},
        {"recipient_account_address", bytes_to_hex(typed_account(recipient_pubkey))},
        {"transaction_type", tx_type},
        {"fee", fee},
        {"transaction_body_bytes", bytes_to_hex(body_bytes)},
        {"signature", bytes_to_hex(signature)}
    };
    // Carry the EXACT signed message bytes as hex (binary-safe). A plaintext
    // string field would corrupt encrypted (non-UTF-8) bytes and mismatch the
    // signature; message_hex preserves them verbatim.
    if (!message_bytes.empty()) {
        tx_json["message_hex"] = bytes_to_hex(message_bytes);
    }
    if (!escrow_json.empty() && !escrow_json.is_null()) {
        tx_json["escrow"] = escrow_json;
    }
    if (version >= 2) tx_json["survival"] = survival;   // signed in the version-2 bytes
    if (version >= 3) tx_json["expiry"] = expiry;       // signed in the version-3 bytes (rule tx_expiry_field)
    return tx_json.dump();
}

// ============================================================================
// Full transaction lifecycle helper
// ============================================================================

// --unsigned: what run_transaction hands the unsigned bytes to instead of signing them. Set by zbc-cli
// (tools/airgap.h); a tool that never sets it refuses --unsigned.
using UnsignedTxHook = std::function<int(const ParsedParams&, const std::vector<uint8_t>& unsigned_tx_bytes,
                                         const std::function<void(const std::string&)>& emit_error)>;
inline UnsignedTxHook& unsigned_tx_hook() { static UnsignedTxHook h; return h; }

// Runs the complete tx lifecycle: build body -> build tx_bytes -> sign -> hash -> submit -> output
// Tool-specific code just needs to provide body_bytes and extra output fields.
// What the last run_transaction's POST came to: its outcome ("accepted", "refused", "unknown", "not_sent", "not_accepted";
// empty when nothing was posted), the node's words and the transaction's hash. zbc-cli voucher-claim tries the next voucher
// under a key only after a refusal.
// expires: the Unix second after which no block may carry the signed bytes (their timestamp + their window: a block dated
// later refuses them), set with the hash.
struct PostReport { std::string outcome, error, hash; int64_t expires = 0; };
inline PostReport& last_post() { static PostReport r; return r; }
// Called by run_transaction once the outcome is known and before the answer is printed: "accepted", "offline", or the
// failed POST's outcome ("refused", "unknown", "not_sent", "not_accepted"), with the answer's extra fields to change.
// A command whose files depend on the outcome settles them here, so the answer names them as they are (voucher-create).
inline std::function<void(const std::string& outcome, json& fields)>& answer_hook() {
    static std::function<void(const std::string&, json&)> h; return h; }

// A node that sends from its own account (address type 17), signing with its node key: tools/node_commands.h.
struct NodeSender { const zoobc::crypto::NodeSigningKey& key; };

// The fee when none was given: the node is asked its price (GET /api/v1/blockchain/estimate-fee) and max(default, the answer)
// is paid; the default is 0.05 ZBC, times the actions of a batch. A short transaction is asked for too: the floor grows with
// the size, the registry and the voted fee scale. A fee that was given is never touched, nor a duty's 0. With no answer
// (offline, or no node there) the default stays, and stderr says it is assumed where it may well not be enough: above
// kLongTransactionBytes of body, message and escrow part, for a schedule of several fires, for a quantum account and for a
// node's own check-in, whose signature may be long; with fee_must_be_asked nothing is signed then. A price below zero is no answer. Returns 0, or
// the exit code after that refusal or the one of a price above kAskedFeeCeiling was emitted.
constexpr size_t kLongTransactionBytes = 256;
inline int default_fee_by_size(ParsedParams& params, uint32_t tx_type, const std::vector<uint8_t>& sender, const std::vector<uint8_t>& body,
                               size_t message_bytes, size_t escrow_bytes, int64_t timestamp, bool node_sender,
                               const std::function<void(const std::string&)>& emit_error) {
    using TT = zoobc::TransactionType;
    const auto type = static_cast<TT>(tx_type);
    if (params.fee_given || params.fee <= 0) return 0;
    uint32_t fires = 0;   // a ScheduledTransfer's remaining_fires stands after three 8-byte fields
    if (type == TT::ScheduledTransfer && body.size() >= 28)
        for (int i = 0; i < 4; ++i) fires |= static_cast<uint32_t>(body[24 + i]) << (8 * i);
    const size_t bytes = body.size() + message_bytes + escrow_bytes;
    // who sends decides whether it pays, and how long its signature is (a quantum account's is 3,828 bytes)
    const bool quantum = sender.size() >= 4 && zoobc::util::TransactionUtil::ReadInt32LE(sender.data()) == zoobc::util::TransactionUtil::ACCOUNT_TYPE_QUANTUM;
    const bool default_doubtful = bytes > kLongTransactionBytes || fires > 1 || node_sender || params.fee_is_inner || quantum;
    if (params.offline && !default_doubtful) return 0;

    std::string query = "/api/v1/blockchain/estimate-fee?type=" + std::to_string(tx_type) + "&body_length=" + std::to_string(body.size()) +
                        "&message_length=" + std::to_string(message_bytes);
    if (type == TT::AttestEvent || node_sender || quantum) query += "&sender=" + bytes_to_hex(sender);
    if (fires >= 1) query += "&fires=" + std::to_string(fires);
    if (type == TT::SetBlockLines) query += "&body=" + bytes_to_hex(body);
    if (zoobc::transaction::batch::IsBatchType(type)) {
        zoobc::model::Transaction t;
        t.transaction_type = type;
        t.transaction_body_bytes = body;
        t.transaction_body_length = static_cast<uint32_t>(body.size());
        query += "&actions=" + std::to_string(zoobc::transaction::batch::ActionCount(t));
    }
    if (params.escrow.active) {
        size_t approver = params.escrow.approver_bytes.size();
        if (approver == 0)
            if (auto a = parse_address(params.escrow.approver, "", AccountUse::Approves); a.IsOk()) approver = a.Value().address.size();
        query += "&escrow=1&escrow_instruction_length=" + std::to_string(params.escrow.instruction.size()) + "&escrow_lock_seconds=" +
                 std::to_string(std::max<int64_t>(0, params.escrow.timeout - timestamp)) + "&escrow_approver_length=" + std::to_string(approver) +
                 "&escrow_kind=" + (params.escrow.escrow_request_id != 0 ? "request" : "single");
    }

    json e;
    if (!params.offline) {
        try {
            const ApiTarget t = parse_api_url(params.api_url);
            auto res = with_api_client(t, [&](auto& c) { return c.Get((t.path_prefix + query).c_str()); });
            if (res && res->status == 200) e = json::parse(res->body, nullptr, false);
        } catch (const std::exception&) {}   // no answer: said below
    }
    if (!e.is_object() || !e.contains("minimum_fee") || !e["minimum_fee"].is_number_unsigned()) {   // the parser's type of every whole number from 0 up
        if (params.fee_must_be_asked)
            return fail(emit_error, exit_code::UNREACHABLE, "the node at " + params.api_url + " did not name the fee of this transaction (GET " + query +
                        "); give " + params.fee_option + "; nothing was signed");
        if (!default_doubtful) return 0;
        std::ostringstream zbc;
        zbc << static_cast<double>(params.fee) / 1e8;
        std::cerr << (params.fee_is_inner ? "inner fee" : "fee") << ": none was given and "
                  << (params.offline ? std::string("no node is asked (--offline)") : "the node at " + escape_text(without_typed_keys(params.api_url)) + " did not name one")
                  << ", so " << params.fee << " atomic units (" << zbc.str() << " ZBC) is assumed. This " << (params.fee_is_inner ? "inner " : "")
                  << "transaction can cost more: ask a node GET " << query << " and give it "
                  << (params.fee_is_inner ? std::string("as inner_fee.") : "with " + std::string(params.fee_option) + " <n>.") << std::endl;
        return 0;
    }
    const uint64_t asked = e["minimum_fee"].get<uint64_t>();   // not int64_t: 18446744073709551615 read as -1 was a low price
    if (asked <= static_cast<uint64_t>(params.fee)) return 0;
    if (asked > static_cast<uint64_t>(kAskedFeeCeiling))
        return fail(emit_error, exit_code::USAGE, "the node at " + params.api_url + " names a fee of " + std::to_string(asked) + " atomic units for this "
                    "transaction of " + std::to_string(bytes) + " bytes, above the " + std::to_string(kAskedFeeCeiling / 100000000) +
                    " ZBC this tool pays without being told: ask another node, or give " + params.fee_option + " if it is meant; nothing was signed");
    std::cerr << (std::string(params.fee_option) == "--fee" ? "fee" : params.fee_option) << ": " << asked
              << " atomic units, the minimum the node names for this transaction (the default, " << params.fee << ", is below it)" << std::endl;
    params.fee = static_cast<int64_t>(asked);
    return 0;
}

// The fee a node names in its answer about a voucher or a reply allowance: the first of `members` that is there. It is the most
// the claim or the reply may cost (a block takes the minimum at its height out of the voucher or the allowance, never more), so
// it needs no ceiling here; it must be a whole number that fits. A text, a fraction, less than none or more than 64 bits hold
// was signed as 0 or -1, or ended in the JSON library's own words. `about`: what was asked for ("voucher", "allowance").
// Returns 0, or the exit code after the refusal was emitted; nothing is signed then.
inline int fee_the_node_names(const json& answer, std::initializer_list<const char*> members, const std::string& about,
                              const std::function<void(const std::string&)>& emit_error, int64_t& fee) {
    const char* named = nullptr;
    for (const char* m : members) if (!named && answer.contains(m)) named = m;
    if (!named || !answer[named].is_number_unsigned() || answer[named].get<uint64_t>() > static_cast<uint64_t>(INT64_MAX))
        return fail(emit_error, exit_code::INTERNAL, "the node's answer about the " + about + " is not the expected JSON");
    fee = answer[named].get<int64_t>();
    return 0;
}

// The fee of the SendZBC inside an online multisig (zbc-cli multisig, zbc-multisig): `given` as typed, or, when it is
// empty, asked as for any other transaction; with no price named the default stands and stderr says that it is assumed
// (an inner transaction that pays too little stays pending for ever). Every participant signs it: nobody can change it afterwards. After
// ensure_signing_context, so that nothing is asked for a chain the tool does not sign for.
constexpr int64_t kDefaultInnerFee = 10000000;   // 0.1 ZBC
inline int multisig_inner_fee(const ParsedParams& outer, const std::string& given, const std::vector<uint8_t>& sender, const std::vector<uint8_t>& body,
                              int64_t timestamp, const std::function<void(const std::string&)>& emit_error, int64_t& fee) {
    if (!given.empty()) { fee = parse_whole_i64(given, "inner_fee"); return 0; }
    ParsedParams inner = outer;
    inner.fee = kDefaultInnerFee;
    inner.fee_given = inner.fee_must_be_asked = false;
    inner.fee_option = "the inner fee";
    inner.fee_is_inner = true;
    inner.escrow = {};                             // --escrow-… belong to the outer transaction
    if (int rc = default_fee_by_size(inner, static_cast<uint32_t>(zoobc::TransactionType::SendZBC), sender, body, 0, 0, timestamp, false, emit_error)) return rc;
    fee = inner.fee;
    return 0;
}

inline int run_transaction(
    const ParsedParams& given,
    uint32_t tx_type,
    const std::vector<uint8_t>& sender_pubkey,       // 32-byte pubkey (ZBC)
    const std::vector<uint8_t>& recipient_address,    // Full address with type prefix, or empty
    const std::vector<uint8_t>& body_bytes,
    const zoobc::crypto::KeyPair& signing_keypair,    // Keypair for signing
    KeyType signing_type,                              // Key type for dispatch
    const json& extra_success_fields,                  // Extra fields to add to JSON success output
    const std::function<void(const std::string&)>& emit_error,
    const std::string& verbose_success_msg = "",
    const json& extra_failure_fields = json(),       // Extra fields for the JSON answer when the POST did not succeed
    const NodeSender* node = nullptr) {              // the sender is this node, not the account of `sender_pubkey`

    last_post() = PostReport{};
    ParsedParams params = given;   // the fee may follow the transaction's size (default_fee_by_size)
    try {
        std::vector<uint8_t> message_bytes(params.message_text.begin(), params.message_text.end());

        // --encrypt: seal the message to the recipient so only they can read it.
        // Only meaningful for ZBC (Ed25519) recipients; the pubkey is the 32 bytes
        // following the 4-byte type prefix of the recipient address.
        if (params.encrypt_message && !message_bytes.empty()) {
            // Only an ordinary ZBC_ account (type 0) carries an Ed25519 key after its type: a ZBS_, Solana, Polkadot,
            // P2WSH or Taproot account is 36 bytes too, but those 32 bytes are no key the recipient can open with.
            if (recipient_address.size() != 36 || recipient_address[0] || recipient_address[1] || recipient_address[2] || recipient_address[3]) {
                return fail(emit_error, exit_code::USAGE, "--encrypt is only supported for ZBC_ recipients (an ordinary account, type 0)");
            }
            std::vector<uint8_t> recipient_pubkey(recipient_address.begin() + 4, recipient_address.end());
            auto enc = zoobc::crypto::MessageEncryption::Encrypt(message_bytes, recipient_pubkey);
            if (!enc.IsOk()) {
                emit_error("Message encryption failed: " + enc.GetError().ToString());
                return 1;
            }
            message_bytes = enc.Value();
        }
        std::vector<uint8_t> escrow_bytes;
        json escrow_json;

        if (params.escrow.active) {
            auto eb_result = build_escrow_data(params.escrow, escrow_json);
            if (!eb_result.IsOk()) {
                return fail(emit_error, exit_code::USAGE, "Invalid escrow approver: " + eb_result.GetError().ToString());
            }
            escrow_bytes = eb_result.Value();
        }

        // A survival deposit makes it a version-2 transaction (rule survival_field); none keeps the
        // version-1 bytes every signer already produces.
        if (params.survival > 0 && params.survival < 10000000)
            return fail(emit_error, exit_code::USAGE, "--survival must be 0 or at least 10000000 (0.1 ZBC, the minimum deposit)");
        // A stated expiry makes it version 3 (rule tx_expiry_field), which carries survival too.
        int32_t version = params.expiry > 0 ? 3 : (params.survival > 0 ? 2 : 1);
        int64_t timestamp = transaction_timestamp(params);

        // Build transaction bytes. The sender as the bytes, the JSON and the reply carry it: a ZBC key (typed by the
        // builder), or the typed account of an Ethereum or Bitcoin key. Both used to go out as a ZBC account holding
        // the foreign key, which no verifier accepts.
        std::vector<uint8_t> tx_bytes;
        std::vector<uint8_t> sender_field = sender_pubkey;
        if (node) {
            const auto& name = node->key.PublicKey().Hash();
            sender_field = zoobc::model::NodeAccount(std::vector<uint8_t>(name.begin(), name.end()));
        } else if (signing_type != KeyType::ZBC) {
            sender_field = sender_account_of(signing_type, signing_keypair.public_key);
        }
        // Sign — for the chain the node at --api serves (or the one named by --genesis); asked before the price, which says
        // nothing for a chain this tool does not sign for.
        if (!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
        if (int rc = default_fee_by_size(params, tx_type, typed_account(sender_field), body_bytes, message_bytes.size(), escrow_bytes.size(), timestamp,
                                         node != nullptr, emit_error)) return rc;
        if (node) {
            tx_bytes = build_transaction_bytes_multikey(
                version, timestamp, sender_field, recipient_address,
                tx_type, params.fee, body_bytes, escrow_bytes, message_bytes, params.survival, params.expiry);
        } else if (signing_type == KeyType::ZBC) {
            tx_bytes = build_transaction_bytes(
                version, timestamp, sender_pubkey, recipient_address,
                tx_type, params.fee, body_bytes, escrow_bytes, message_bytes, params.survival, params.expiry);
        } else {
            tx_bytes = build_transaction_bytes_multikey(
                version, timestamp, sender_field, recipient_address,
                tx_type, params.fee, body_bytes, escrow_bytes, message_bytes, params.survival, params.expiry);
        }

        // --unsigned (air-gap signing): the bytes are built for the account named by --from; its key is on
        // another computer. Hand them over instead of signing.
        if (params.unsigned_tx) {
            if (!unsigned_tx_hook()) return fail(emit_error, exit_code::USAGE, "--unsigned is not available in this tool (use zbc-cli)");
            return unsigned_tx_hook()(params, tx_bytes, emit_error);
        }
        DerivedKeys dk;
        dk.type = signing_type;
        dk.keypair = signing_keypair;
        auto sign_result = node ? sign_as_node(tx_bytes, node->key) : sign_transaction(tx_bytes, dk);
        if (!sign_result.IsOk()) {
            emit_error("Failed to sign transaction: " + sign_result.GetError().ToString());
            return 1;
        }
        auto signature = sign_result.Value().signature;

        // Hash
        auto hash_result = calculate_tx_hash(tx_bytes, signature);
        if (!hash_result.IsOk()) {
            emit_error("Failed to calculate transaction hash: " + hash_result.GetError().ToString());
            return 1;
        }
        auto tx_hash = hash_result.Value();

        // 0.6.0: the recipient goes typed, as signed (a ZBC recipient used to lose its type prefix here).
        const std::vector<uint8_t> recipient_for_json = recipient_address;

        auto json_payload = build_json_payload(
            version, timestamp, sender_field, recipient_for_json,
            tx_type, params.fee, body_bytes, signature,
            message_bytes, escrow_json, params.survival, params.expiry);

        // The fields every success reply carries (spec/cli-contract.md), online or offline.
        json contract_fields = {
            {"transaction_hash", bytes_to_hex(tx_hash)},
            {"transaction_type", tx_type},
            {"sender_account_address", bytes_to_hex(typed_account(sender_field))},
            {"recipient_account_address", bytes_to_hex(typed_account(recipient_for_json))},
            {"fee", params.fee},
            {"timestamp", timestamp},
            {"version", version},
            {"survival", params.survival},
            {"expiry", params.expiry}
        };
        if (signing_context().version == 2) {
            contract_fields["chain_genesis"] = bytes_to_hex(signing_context().genesis_hash);
            const std::string name = known_chain_name(bytes_to_hex(signing_context().genesis_hash));
            if (!name.empty()) contract_fields["chain"] = name;
        }

        // --offline: everything a submitter, a verifier or a port in another language needs to
        // reproduce this transaction byte for byte, and nothing sent anywhere.
        if (params.offline) {
            std::vector<uint8_t> full_bytes(tx_bytes);
            full_bytes.insert(full_bytes.end(), signature.begin(), signature.end());
            const auto& ctx = signing_context();
            const auto& digest = sign_result.Value().tx_bytes_hash;
            json offline_fields = extra_success_fields;
            if (answer_hook()) answer_hook()("offline", offline_fields);
            if (params.json_output) {
                json result = contract_fields;
                result["success"] = true;
                result["offline"] = true;
                result["signing_version"] = ctx.version;
                if (ctx.version == 2) result["genesis_hash"] = bytes_to_hex(ctx.genesis_hash);
                result["unsigned_bytes"] = bytes_to_hex(tx_bytes);
                result["digest"] = bytes_to_hex(digest);
                result["signature"] = bytes_to_hex(signature);
                result["transaction_bytes"] = bytes_to_hex(full_bytes);
                result["payload"] = json::parse(json_payload);
                if (!params.message_text.empty()) result["message"] = params.message_text;
                if (params.escrow.active) result["escrow"] = escrow_json;
                for (auto& [key, val] : offline_fields.items()) result[key] = val;
                std::cout << result.dump(2) << std::endl;
            } else {
                std::cout << "OFFLINE: transaction built and signed, not submitted" << std::endl << std::endl
                          << "Transaction hash:  " << bytes_to_hex(tx_hash) << std::endl
                          << "Signing version:   " << ctx.version
                          << (ctx.version == 2 ? " (genesis " + bytes_to_hex(ctx.genesis_hash) + ")" : "") << std::endl
                          << "Timestamp:         " << timestamp << std::endl
                          << "Unsigned bytes:    " << bytes_to_hex(tx_bytes) << std::endl
                          << "Digest:            " << bytes_to_hex(digest) << std::endl
                          << "Signature:         " << bytes_to_hex(signature) << std::endl
                          << "Transaction bytes: " << bytes_to_hex(full_bytes) << std::endl
                          << "Payload:           " << json_payload << std::endl;
            }
            return 0;
        }

        // Submit. The hash is said before anything is sent, and every answer after the POST carries it with the signed
        // bytes and the body: when the outcome is unknown (a timeout, a 5xx from a gateway, an answer that does not name
        // this transaction) the same bytes can be sent again safely (one hash, never executed twice) or the hash polled;
        // running the command again would sign a second transaction and pay twice.
        const std::string tx_hash_hex = bytes_to_hex(tx_hash);
        last_post().hash = tx_hash_hex;
        last_post().expires = timestamp + (params.expiry > 0 ? std::min<int64_t>(params.expiry, zoobc::constants::TRANSACTION_EXPIRY_CAP)
                                                             : zoobc::constants::TRANSACTION_EXPIRATION_OFFSET);
        std::cerr << "Sending transaction " << tx_hash_hex << " to " << escape_text(without_typed_keys(params.api_url)) << std::endl;
        auto submit_result = submit_transaction(params.api_url, json_payload);
        if (submit_result.ok && !answer_names(submit_result, tx_hash_hex)) submit_result.ok = false;

        if (!submit_result.ok) {
            const PostVerdict verdict = judge_post(submit_result, params.api_url);
            const std::string& outcome = verdict.outcome;
            std::vector<uint8_t> full_bytes(tx_bytes);
            full_bytes.insert(full_bytes.end(), signature.begin(), signature.end());
            const int code = verdict.code;
            const std::string& error = verdict.error;
            last_exit_code() = code;
            last_post().outcome = outcome;
            last_post().error = error;
            json failure_fields = extra_failure_fields;
            if (answer_hook()) { if (!failure_fields.is_object()) failure_fields = json::object(); answer_hook()(outcome, failure_fields); }
            const bool unknown = outcome == "unknown";
            const std::string advice = unknown
                ? "The transaction may have reached the node. Do NOT run this command again (that signs a second transaction): "
                  "poll /api/v1/transactions/" + tx_hash_hex + "/status, or send the same signed bytes again (save \"signed\" "
                  "to a file and run zbc-cli submit <file>, or POST \"payload\" to /api/v1/transactions)."
                : (outcome == "refused" ? "The node refused this transaction; nothing of it was executed."
                   : outcome == "not_sent" && submit_result.http_code != 0
                       ? "No node received it from this request; sending the same signed bytes again is safe (if they were sent "
                         "before, read /api/v1/transactions/" + tx_hash_hex + "/status first)."
                       : "Nothing was accepted; sending the same signed bytes again is safe.");
            const auto& ctx = signing_context();
            json signed_doc;
            if (ctx.version == 2 && ctx.genesis_hash.size() == 32)   // the SIGNED file zbc-cli submit re-sends (a ZBC_ sender)
                signed_doc = {{"format", "zbc-signed-v1"}, {"chain_genesis", bytes_to_hex(ctx.genesis_hash)}, {"signing_version", 2},
                              {"tx_type", tx_type}, {"sender_account_address", bytes_to_hex(typed_account(sender_field))},
                              {"unsigned_tx_hex", bytes_to_hex(tx_bytes)}, {"signature", bytes_to_hex(signature)},
                              {"payload", json::parse(json_payload)}};
            if (params.json_output) {
                json result = {
                    {"success", false},
                    {"error", error},
                    {"exit_code", code},
                    {"error_class", exit_code::name(code)},
                    {"outcome", outcome},
                    {"transaction_hash", tx_hash_hex},
                    {"transaction_bytes", bytes_to_hex(full_bytes)},
                    {"payload", json::parse(json_payload)},
                    {"retry", advice}
                };
                if (submit_result.http_code) {   // a body that is not JSON is carried as its text (a discarded value is no JSON)
                    result["http_code"] = submit_result.http_code;
                    result["api_response"] = submit_result.response_json.is_discarded() ? json(submit_result.response_body) : submit_result.response_json;
                }
                if (!signed_doc.is_null()) result["signed"] = signed_doc;
                if (failure_fields.is_object())
                    for (auto& [key, val] : failure_fields.items()) if (!result.contains(key)) result[key] = val;
                std::cout << result.dump(2, ' ', false, json::error_handler_t::replace) << std::endl;
            } else {
                std::cerr << "FAILED: " << escape_text(error, true) << " (" << exit_code::name(code) << ")" << std::endl;
                if (submit_result.http_code) std::cerr << "HTTP " << submit_result.http_code << ": " << escape_text(submit_result.response_body, true) << std::endl;
                std::cerr << "Transaction hash:  " << tx_hash_hex << std::endl
                          << "Transaction bytes: " << bytes_to_hex(full_bytes) << std::endl
                          << "Payload:           " << json_payload << std::endl
                          << advice << std::endl;
            }
            return code;
        }

        if (submit_result.ok) {
            last_post().outcome = "accepted";
            json success_fields = extra_success_fields;
            if (answer_hook()) answer_hook()("accepted", success_fields);
            if (params.json_output) {
                json result = contract_fields;
                result["success"] = true;
                result["api_response"] = submit_result.response_json;
                if (!params.message_text.empty()) result["message"] = params.message_text;
                if (params.escrow.active) result["escrow"] = escrow_json;
                // Merge extra fields
                for (auto& [key, val] : success_fields.items()) {
                    result[key] = val;
                }
                std::cout << result.dump(2) << std::endl;
            } else {
                if (!verbose_success_msg.empty()) {
                    std::cout << verbose_success_msg << std::endl;
                } else {
                    std::cout << "SUCCESS: Transaction submitted!" << std::endl;
                }
                std::cout << std::endl;
                std::cout << "Transaction Hash: " << bytes_to_hex(tx_hash) << std::endl;
            }
        }

    } catch (const std::exception& e) {
        emit_error(e.what());
        return 1;
    }

    return 0;
}

// ============================================================================
// Convenience: sodium init check
// ============================================================================

inline bool init_sodium(const std::function<void(const std::string&)>& emit_error) {
    if (sodium_init() < 0) {
        emit_error("Failed to initialize libsodium");
        return false;
    }
    return true;
}

}  // namespace txc

#endif  // ZOOBC_TOOLS_TX_COMMON_H
