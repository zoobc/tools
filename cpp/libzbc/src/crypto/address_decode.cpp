// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "zoobc/crypto/address_decode.h"
#include "zoobc/crypto/quantum_account.h"

#include <algorithm>
#include <cctype>
#include <cstring>

#include "zoobc/crypto/bitcoin_signature.h"
#include "zoobc/crypto/bitcoin_transaction.h"
#include "zoobc/crypto/hash.h"
#include "zoobc/crypto/slip10.h"
#include "zoobc/crypto/ss58.h"
#include "zoobc/util/transaction_util.h"

namespace zoobc {
namespace crypto {

namespace {

using AT = util::TransactionUtil;

std::vector<uint8_t> withType(int32_t type, const std::vector<uint8_t>& payload) {
    std::vector<uint8_t> out;
    out.reserve(4 + payload.size());
    out.push_back(static_cast<uint8_t>(type & 0xFF));
    out.push_back(static_cast<uint8_t>((type >> 8) & 0xFF));
    out.push_back(static_cast<uint8_t>((type >> 16) & 0xFF));
    out.push_back(static_cast<uint8_t>((type >> 24) & 0xFF));
    out.insert(out.end(), payload.begin(), payload.end());
    return out;
}

bool isHex(const std::string& s, size_t n) {
    if (s.size() != n) return false;
    for (char c : s) if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    return true;
}

std::vector<uint8_t> hexBytes(const std::string& s) {
    std::vector<uint8_t> out;
    out.reserve(s.size() / 2);
    for (size_t i = 0; i + 1 < s.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoul(s.substr(i, 2), nullptr, 16)));
    return out;
}

// base58check: payload followed by the first 4 bytes of double-SHA256. Returns the payload without
// the checksum, or empty on a checksum failure — which is the whole point: it is what stops a
// Solana key from being read as a Bitcoin address.
std::vector<uint8_t> b58check(const std::string& s) {
    bool ok = false;
    auto raw = Base58Decode(s, ok);
    if (!ok || raw.size() < 5) return {};
    std::vector<uint8_t> body(raw.begin(), raw.end() - 4);
    auto h = Hash::DoubleSHA256(body);
    if (h.IsErr()) return {};
    const auto& d = h.Value();
    for (int i = 0; i < 4; i++)
        if (d[static_cast<size_t>(i)] != raw[raw.size() - 4 + static_cast<size_t>(i)]) return {};
    return body;
}

// Ripple uses its own base58 alphabet, not Bitcoin's — the same 58 symbols in a different order.
// Transliterating into the Bitcoin alphabet lets the shared decoder do the arithmetic, rather than
// carrying a second base58 implementation that could drift from the first.
std::string rippleToBitcoinAlphabet(const std::string& s) {
    static const char* kRipple  = "rpshnaf39wBUDNEGHJKLM4PQRST7VWXYZ2bcdeCg65jkm8oFqi1tuvAxyz";
    static const char* kBitcoin = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    std::string out;
    out.reserve(s.size());
    for (char c : s) {
        const char* p = std::strchr(kRipple, c);
        if (!p || !c) return {};          // not a ripple-base58 character
        out.push_back(kBitcoin[p - kRipple]);
    }
    return out;
}

// A ZooBC identifier is 59 significant characters — a 3-letter prefix and 56 of base32 — and
// everything else in the written form is cosmetic: '_' and '-' (interchangeably, mixed) and
// whitespace from a line-wrapped paste; a form with no separator at all is the same identifier.
// That is the wallet's rule and ZoobcAddress::Decode's, and detection has to agree with it, or a
// spelling the wallet accepts is refused as "unrecognised" here while the same string decodes one
// call deeper — and a ZBS address typed as a ZBC account because only its prefix check looked at
// the separator.
bool zbcSeparator(char c) { return c == '_' || c == '-'; }

std::string zbcSignificant(const std::string& a) {
    std::string n;
    for (char c : a) {
        if (zbcSeparator(c) || std::isspace(static_cast<unsigned char>(c))) continue;
        n.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    return n;
}

bool zbcPrefixIs(const std::string& a, const char* p) {
    const std::string n = zbcSignificant(a);   // the prefix is the first three significant characters
    return n.size() >= 3 && n[0] == p[0] && n[1] == p[1] && n[2] == p[2];
}

// Shape only (Decode verifies): PREFIX then a separator, or — with no separator at all — 59
// significant characters that are all base32 after an account prefix. The bare form is gated on
// ZBC/ZBS because without a separator nothing else marks the string as ZooBC; the checksum decides.
bool looksZbc(const std::string& a) {
    if (a.size() > 4 && zbcSeparator(a[3])) return true;
    const std::string n = zbcSignificant(a);
    if (n.size() != 59 || !(n.compare(0, 3, "ZBC") == 0 || n.compare(0, 3, "ZBS") == 0 || n.compare(0, 3, quantum_account::kTextPrefix) == 0)) return false;
    static const char* kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    for (size_t i = 3; i < n.size(); i++)
        if (n[i] == '\0' || std::strchr(kAlphabet, n[i]) == nullptr) return false;
    return true;
}

Result<DecodedAddress> zbcForm(const std::string& a) {
    const bool quantum = zbcPrefixIs(a, quantum_account::kTextPrefix);
    auto dec = quantum ? ZoobcAddress::DecodeAs(a, quantum_account::kTextPrefix) : ZoobcAddress::Decode(a);
    if (dec.IsErr()) return Error{ErrorCode::ValidationError, "invalid ZooBC address checksum"};
    // ZBS_ is a DataSet object's own fundable address: type 10, so a transfer credits the dataset's
    // storage balance rather than a same-bytes ordinary account.
    // ZBQ_ is an account that signs with Ed25519 and ML-DSA-44 (type 18, release 0.7.3).
    const int32_t type = zbcPrefixIs(a, "ZBS") ? AT::ACCOUNT_TYPE_DATASET
                       : quantum ? AT::ACCOUNT_TYPE_QUANTUM : AT::ACCOUNT_TYPE_ZBC;
    return DecodedAddress{withType(type, dec.Value()), type, type == AT::ACCOUNT_TYPE_DATASET ? "dataset" : "zoobc"};
}

}  // namespace

AddressChain ParseAddressChain(const std::string& name) {
    std::string n;
    for (char c : name) n.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    if (n == "zbc" || n == "zoobc")                    return AddressChain::ZooBC;
    if (n == "btc" || n == "bitcoin")                  return AddressChain::Bitcoin;
    if (n == "eth" || n == "ethereum" || n == "evm")   return AddressChain::Ethereum;
    if (n == "sol" || n == "solana")                   return AddressChain::Solana;
    if (n == "dot" || n == "polkadot" || n == "substrate") return AddressChain::Polkadot;
    if (n == "ada" || n == "cardano")                  return AddressChain::Cardano;
    if (n == "xrp" || n == "ripple")                   return AddressChain::Ripple;
    if (n == "trx" || n == "tron")                     return AddressChain::Tron;
    if (n == "xtz" || n == "tezos")                    return AddressChain::Tezos;
    if (n == "zbs" || n == "dataset")                  return AddressChain::DataSet;
    return AddressChain::Auto;
}

std::string AccountTypeName(int32_t t) {
    switch (t) {
        case AT::ACCOUNT_TYPE_ZBC:         return "ZooBC";
        case AT::ACCOUNT_TYPE_BTC:         return "Bitcoin";
        case AT::ACCOUNT_TYPE_ETH:         return "Ethereum";
        case AT::ACCOUNT_TYPE_ESTONIA_EID: return "Estonia eID";
        case AT::ACCOUNT_TYPE_BTC_P2PKH:   return "Bitcoin P2PKH";
        case AT::ACCOUNT_TYPE_BTC_P2SH:    return "Bitcoin P2SH";
        case AT::ACCOUNT_TYPE_BTC_P2WPKH:  return "Bitcoin P2WPKH";
        case AT::ACCOUNT_TYPE_BTC_P2WSH:   return "Bitcoin P2WSH";
        case AT::ACCOUNT_TYPE_BTC_P2TR:    return "Bitcoin Taproot";
        case AT::ACCOUNT_TYPE_DATASET:     return "DataSet";
        case AT::ACCOUNT_TYPE_SOLANA:      return "Solana";
        case AT::ACCOUNT_TYPE_POLKADOT:    return "Polkadot";
        case AT::ACCOUNT_TYPE_CARDANO:     return "Cardano";
        case AT::ACCOUNT_TYPE_RIPPLE:      return "Ripple";
        case AT::ACCOUNT_TYPE_TRON:        return "Tron";
        case AT::ACCOUNT_TYPE_TEZOS:       return "Tezos";
        case AT::ACCOUNT_TYPE_NODE:        return "Node";
        case AT::ACCOUNT_TYPE_QUANTUM:     return "Quantum";
        default:                           return "type " + std::to_string(t);
    }
}


// Plain bech32 (BIP-173 checksum, no witness-version semantics): hrp + 8-bit payload. Cardano
// addresses are bech32 with hrp "addr" and a byte payload whose first byte is the header; reading
// them with the segwit decoder made the header's high bits a "witness version" and then demanded
// the bech32m checksum that version implies, so every Cardano address was refused.
static bool bech32_plain_decode(const std::string& in, std::string& hrp_out, std::vector<uint8_t>& bytes_out) {
    static const char* CS = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    std::string s; s.reserve(in.size());
    bool lower = false, upper = false;
    for (char c : in) { if (c >= 'a' && c <= 'z') lower = true; if (c >= 'A' && c <= 'Z') upper = true; s.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c)))); }
    if (lower && upper) return false;
    const auto pos = s.rfind('1');
    if (pos == std::string::npos || pos < 1 || pos + 7 > s.size() || s.size() > 1023) return false;
    hrp_out = s.substr(0, pos);
    std::vector<uint8_t> data;
    for (size_t i = pos + 1; i < s.size(); ++i) { const char* f = std::strchr(CS, s[i]); if (!f || !s[i]) return false; data.push_back(static_cast<uint8_t>(f - CS)); }
    // checksum
    std::vector<uint8_t> v; for (char c : hrp_out) v.push_back(static_cast<uint8_t>(c) >> 5); v.push_back(0); for (char c : hrp_out) v.push_back(static_cast<uint8_t>(c) & 31);
    v.insert(v.end(), data.begin(), data.end());
    uint32_t chk = 1; static const uint32_t G[5] = {0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3};
    for (uint8_t x : v) { uint8_t b = static_cast<uint8_t>(chk >> 25); chk = ((chk & 0x1ffffff) << 5) ^ x; for (int k = 0; k < 5; ++k) if ((b >> k) & 1) chk ^= G[k]; }
    if (chk != 1) return false;                                   // bech32 (not bech32m)
    data.resize(data.size() - 6);
    uint32_t acc = 0; int bits = 0; bytes_out.clear();
    for (uint8_t d : data) { acc = (acc << 5) | d; bits += 5; if (bits >= 8) { bits -= 8; bytes_out.push_back(static_cast<uint8_t>((acc >> bits) & 0xff)); } }
    if (bits >= 5 || ((acc << (8 - bits)) & 0xff)) return false;   // bad padding
    return true;
}

// The chain an account type is written in, for a hint the detected address must agree with.
static AddressChain ChainOfType(int32_t t) {
    switch (t) {
        case AT::ACCOUNT_TYPE_ZBC: case AT::ACCOUNT_TYPE_QUANTUM: return AddressChain::ZooBC;
        case AT::ACCOUNT_TYPE_DATASET:    return AddressChain::DataSet;
        case AT::ACCOUNT_TYPE_BTC: case AT::ACCOUNT_TYPE_BTC_P2PKH: case AT::ACCOUNT_TYPE_BTC_P2SH:
        case AT::ACCOUNT_TYPE_BTC_P2WPKH: case AT::ACCOUNT_TYPE_BTC_P2WSH: case AT::ACCOUNT_TYPE_BTC_P2TR:
                                          return AddressChain::Bitcoin;
        case AT::ACCOUNT_TYPE_ETH:        return AddressChain::Ethereum;
        case AT::ACCOUNT_TYPE_SOLANA:     return AddressChain::Solana;
        case AT::ACCOUNT_TYPE_POLKADOT:   return AddressChain::Polkadot;
        case AT::ACCOUNT_TYPE_CARDANO:    return AddressChain::Cardano;
        case AT::ACCOUNT_TYPE_RIPPLE:     return AddressChain::Ripple;
        case AT::ACCOUNT_TYPE_TRON:       return AddressChain::Tron;
        case AT::ACCOUNT_TYPE_TEZOS:      return AddressChain::Tezos;
        default:                          return AddressChain::Auto;
    }
}

static const char* ChainName(AddressChain c) {
    switch (c) {
        case AddressChain::Bitcoin: return "Bitcoin";
        case AddressChain::Cardano: return "Cardano";
        case AddressChain::Ripple:  return "Ripple";
        case AddressChain::Tron:    return "Tron";
        case AddressChain::Tezos:   return "Tezos";
        default:                    return "matching";
    }
}

static Result<DecodedAddress> DetectAddress(const std::string& a);

Result<DecodedAddress> DecodeAddress(const std::string& input, AddressChain hint) {
    std::string a = input;
    a.erase(0, a.find_first_not_of(" \t\r\n"));
    if (auto e = a.find_last_not_of(" \t\r\n"); e != std::string::npos) a.erase(e + 1);
    if (a.empty()) return Error{ErrorCode::ValidationError, "empty address"};

    // ---- explicit chain wins, so an operator can always override detection ---------------------
    if (hint == AddressChain::Ethereum) {
        std::string h = (a.size() > 2 && a[0] == '0' && (a[1] == 'x' || a[1] == 'X')) ? a.substr(2) : a;
        if (!isHex(h, 40)) return Error{ErrorCode::ValidationError, "not a 20-byte Ethereum address"};
        return DecodedAddress{withType(AT::ACCOUNT_TYPE_ETH, hexBytes(h)), AT::ACCOUNT_TYPE_ETH, "ethereum"};
    }
    if (hint == AddressChain::Solana) {
        bool ok = false; auto d = Base58Decode(a, ok);
        if (!ok || d.size() != 32) return Error{ErrorCode::ValidationError, "not a 32-byte Solana address"};
        return DecodedAddress{withType(AT::ACCOUNT_TYPE_SOLANA, d), AT::ACCOUNT_TYPE_SOLANA, "solana"};
    }
    if (hint == AddressChain::Polkadot) {
        auto ss = Ss58Decode(a);
        if (!ss.ok) return Error{ErrorCode::ValidationError, "not a valid SS58 address"};
        return DecodedAddress{withType(AT::ACCOUNT_TYPE_POLKADOT, ss.account_id), AT::ACCOUNT_TYPE_POLKADOT, "polkadot"};
    }
    if (hint == AddressChain::ZooBC || hint == AddressChain::DataSet) return zbcForm(a);

    // Bitcoin, Cardano, Ripple, Tron and Tezos each have formats detection already reads by checksum, so for them
    // the hint is a check, not a reading: an address that reads as another chain is refused, never typed as it.
    // (They used to fall through here unchecked, so --chain tron with a 0x address made an Ethereum account.)
    auto detected = DetectAddress(a);
    if (hint != AddressChain::Auto && detected.IsOk() && ChainOfType(detected.Value().account_type) != hint)
        return Error{ErrorCode::ValidationError, std::string("not a ") + ChainName(hint) + " address: it reads as " +
                                                     AccountTypeName(detected.Value().account_type)};
    return detected;
}

static Result<DecodedAddress> DetectAddress(const std::string& a) {
    // A text that begins like one form's address and is refused as it (bech32 "bc1"/"tb1"/"bcrt1" in any case, Cardano
    // "addr1"/"ADDR1", Tron "T" and 34 characters, Ripple "r" and 25 to 35, Tezos "tz1") is not refused yet: it goes on
    // to the forms below that carry a checksum (Tron, Ripple, Tezos, Polkadot SS58), and is the address of the one that
    // reads it. A Tron address can begin "TB1" (about 1 in 1,500) and a Polkadot address of SS58 prefix 1, 4, 5 or 8 can
    // begin with any of those prefixes; until 0.7.0 both were refused here as a broken Bitcoin or Cardano address, so
    // their holders could not be paid. The forms with no checksum (Solana's base58 of 32 bytes, 64 hex) are NOT tried for
    // such a text: a "bc1…" or "addr1…" address with a mistake AFTER its first three characters, if it comes to 43
    // characters, is base58 of 32 bytes about one time in twelve, and reading it as a Solana key would pay a key nobody
    // holds. A mistake IN the first three characters breaks the beginning ("hbc1q…", "bbc1q…": 1 in 13 inserts, 1 in 17
    // doublings, 1 in 4 for upper-case "BC1Q…" were read as Solana before 0.7.0): the one-case rule catches it, because
    // bech32 is written in one case and a real Solana key practically never is: a text whose letters are all lower or all
    // upper case but for at most one (an inserted letter of the other case: "Hbc1q…") is never read as a Solana key here
    // (0 of 2,000,000 random Solana keys is so written; about 5 in 10^10 would be). Both kinds of Solana key (one that
    // begins so, about 1 in 26,000; one in one case) are read with the chain named (--chain solana). 64 hex is never an
    // account to DecodeAccountAddress without the chain named ZooBC, and the API and the archival take hex as stored
    // bytes before this decoder. Two forms read one text only once: an upper-case regtest P2WPKH
    // (BCRT1Q…) with no "0" is also base58 of 32 bytes, and is Bitcoin, read first and checked by its checksum; every
    // other form's bytes have their own length and version (docs/ADDRESS_FORMAT.md, "Which form a text is"; test
    // AddressForms).
    std::string refusal;   // the sentences of the forms the text began like and that refused it, in order
    auto refused = [&refusal](const std::string& why) { refusal += (refusal.empty() ? "" : "; ") + why; };

    // ---- Ethereum: 0x + 40 hex ---------------------------------------------------------------
    if (a.size() == 42 && a[0] == '0' && (a[1] == 'x' || a[1] == 'X') && isHex(a.substr(2), 40))
        return DecodedAddress{withType(AT::ACCOUNT_TYPE_ETH, hexBytes(a.substr(2))), AT::ACCOUNT_TYPE_ETH, "ethereum"};

    // ---- ZooBC family: PREFIX then '_' or '-' then base32, or the bare 59-character form -------
    if (looksZbc(a)) return zbcForm(a);

    // ---- Bitcoin bech32 / bech32m: version+program decide the script type ---------------------
    {
        std::string low;
        for (size_t i = 0; i < std::min<size_t>(5, a.size()); i++)
            low.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(a[i]))));
        if (low.rfind("bc1", 0) == 0 || low.rfind("tb1", 0) == 0 || low.rfind("bcrt1", 0) == 0) {
            auto d = Bech32SegwitDecode(a);
            if (d.IsErr()) {
                refused("invalid Bitcoin bech32 address");
            } else {
                const auto& v = d.Value();
                if (v.witness_version == 0 && v.program.size() == 20)
                    return DecodedAddress{withType(AT::ACCOUNT_TYPE_BTC_P2WPKH, v.program), AT::ACCOUNT_TYPE_BTC_P2WPKH, "bitcoin-p2wpkh"};
                if (v.witness_version == 0 && v.program.size() == 32)
                    return DecodedAddress{withType(AT::ACCOUNT_TYPE_BTC_P2WSH, v.program), AT::ACCOUNT_TYPE_BTC_P2WSH, "bitcoin-p2wsh"};
                if (v.witness_version == 1 && v.program.size() == 32)
                    return DecodedAddress{withType(AT::ACCOUNT_TYPE_BTC_P2TR, v.program), AT::ACCOUNT_TYPE_BTC_P2TR, "bitcoin-taproot"};
                refused("unsupported Bitcoin witness program");
            }
        }
    }

    // ---- Bitcoin base58check: 25 bytes, version byte picks P2PKH vs P2SH ----------------------
    if ((a[0] == '1' || a[0] == '3') && a.size() >= 26 && a.size() <= 35) {
        bool ok = false; auto raw = Base58Decode(a, ok);
        if (ok && raw.size() == 25) {
            auto body = b58check(a);
            if (!body.empty() && body.size() == 21) {
                if (body[0] == 0x00)
                    return DecodedAddress{withType(AT::ACCOUNT_TYPE_BTC_P2PKH, {body.begin()+1, body.end()}), AT::ACCOUNT_TYPE_BTC_P2PKH, "bitcoin-p2pkh"};
                if (body[0] == 0x05)
                    return DecodedAddress{withType(AT::ACCOUNT_TYPE_BTC_P2SH, {body.begin()+1, body.end()}), AT::ACCOUNT_TYPE_BTC_P2SH, "bitcoin-p2sh"};
            }
        }
        // Not a valid Bitcoin address — fall through. A 32-byte Solana key can start with 1 or 3.
    }

    // ---- Cardano: plain bech32 "addr"; the account is the 28-byte blake2b-224 hash of the payment key ----------
    // An enterprise address (header 0x61: payment key, main network) is that hash and nothing else. A base address
    // (headers 0x01 and 0x21: payment key, then a stake key or a stake script; what Cardano's own wallets show,
    // addr1q…/addr1y…) carries the same payment key hash and a stake part, which holds no money: it is read as the
    // SAME account, the enterprise address of its payment key (written addr1v…). Every other kind names no key that
    // could sign, or another network, and is refused with a sentence that names it. (A transaction carries typed
    // account bytes, not address text; a base address is over 100 characters, so no 64-byte token name is one.)
    //
    // Release 0.6.3 decided only text that starts with "addr1" or "ADDR1" here; anything else went on to the detectors
    // below (a 43-character "stake1222…" is a Solana key to them). Text this release recognises as Cardano by a wider
    // prefix (a testnet or reward address, "addr1" in mixed case) goes on too, and its sentence is given only when
    // nothing below reads it (cardano_note, at the end): an address parameter reads every text 0.6.3 read as an address
    // the same way, and a real reward or testnet address still gets its sentence. (Consensus does not read this decoder:
    // rules token_name_not_address and bridge_withdrawal_credit read release 0.6.3's copy, util/address_text_063.h.)
    std::string cardano_note;
    {
        std::string low;
        for (size_t i = 0; i < std::min<size_t>(11, a.size()); i++)
            low.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(a[i]))));
        const bool decided_in_063 = a.size() > 5 && (a.compare(0, 5, "addr1") == 0 || a.compare(0, 5, "ADDR1") == 0);
        if (low.rfind("addr_test1", 0) == 0)
            cardano_note = "a Cardano testnet address: the account is the main network's addr1… address of the same key";
        else if (low.rfind("stake1", 0) == 0 || low.rfind("stake_test1", 0) == 0)
            cardano_note = "a Cardano reward (stake) address: it holds no payment key, so it names no account";
        else if (!decided_in_063 && a.size() > 5 && low.rfind("addr1", 0) == 0)
            cardano_note = "invalid Cardano address (a typo or a wrong checksum)";
        if (decided_in_063) {
            auto cardano = [&]() -> Result<DecodedAddress> {
                std::string hrp; std::vector<uint8_t> bytes;
                if (!bech32_plain_decode(a, hrp, bytes) || hrp != "addr" || bytes.empty())
                    return Error{ErrorCode::ValidationError, "invalid Cardano address (a typo or a wrong checksum)"};
                const uint8_t kind = bytes[0] >> 4, network = bytes[0] & 0x0f;
                if (network != 1)
                    return Error{ErrorCode::ValidationError, "a Cardano address of another network than the main network (network id " +
                                                                 std::to_string(network) + ")"};
                const bool enterprise = kind == 6 && bytes.size() == 29, base = (kind == 0 || kind == 2) && bytes.size() == 57;
                if (enterprise || base)
                    return DecodedAddress{withType(AT::ACCOUNT_TYPE_CARDANO, {bytes.begin() + 1, bytes.begin() + 29}), AT::ACCOUNT_TYPE_CARDANO,
                                          base ? "cardano-base" : "cardano"};
                if (kind == 1 || kind == 3)
                    return Error{ErrorCode::ValidationError, "a Cardano base address whose payment part is a script: no key signs for it"};
                if (kind == 4)
                    return Error{ErrorCode::ValidationError, "a Cardano pointer address: give the base (addr1q…) or enterprise (addr1v…) address of the payment key"};
                if (kind == 5)
                    return Error{ErrorCode::ValidationError, "a Cardano pointer address of a script: no key signs for it"};
                if (kind == 7)
                    return Error{ErrorCode::ValidationError, "a Cardano enterprise address of a script: no key signs for it"};
                if (kind == 14 || kind == 15)
                    return Error{ErrorCode::ValidationError, "a Cardano reward (stake) address: it holds no payment key, so it names no account"};
                return Error{ErrorCode::ValidationError, "invalid Cardano address (a header or a length no Cardano address has)"};
            };
            auto c = cardano();
            if (c.IsOk()) return c;
            refused(c.GetError().message);
        }
    }

    // ---- Tron: base58check, 0x41 + 20-byte Keccak address ------------------------------------
    if (a[0] == 'T' && a.size() == 34) {
        auto body = b58check(a);
        if (body.size() == 21 && body[0] == 0x41)
            return DecodedAddress{withType(AT::ACCOUNT_TYPE_TRON, {body.begin()+1, body.end()}), AT::ACCOUNT_TYPE_TRON, "tron"};
        refused("invalid Tron address");
    }

    // ---- Ripple: base58check (ripple alphabet upstream), 0x00 + 20-byte HASH160 ---------------
    if (a[0] == 'r' && a.size() >= 25 && a.size() <= 35) {
        auto body = b58check(rippleToBitcoinAlphabet(a));
        if (body.size() == 21 && body[0] == 0x00)
            return DecodedAddress{withType(AT::ACCOUNT_TYPE_RIPPLE, {body.begin()+1, body.end()}), AT::ACCOUNT_TYPE_RIPPLE, "ripple"};
        refused("invalid Ripple address");
    }

    // ---- Tezos: base58check tz1 + 20-byte blake2b-160 key hash --------------------------------
    if (a.compare(0, 3, "tz1") == 0) {
        // tz1 = base58check(0x06a19f || blake2b-160(pubkey)): a 20-byte HASH, which is what the
        // Tezos verifier checks the signing key against. 35 (a 32-byte key) matched no real tz1.
        auto body = b58check(a);
        if (body.size() == 23 && body[0] == 0x06 && body[1] == 0xa1 && body[2] == 0x9f)
            return DecodedAddress{withType(AT::ACCOUNT_TYPE_TEZOS, {body.begin()+3, body.end()}), AT::ACCOUNT_TYPE_TEZOS, "tezos"};
        refused("invalid Tezos address");
    }

    // ---- Polkadot SS58: checked BEFORE bare Solana, because it carries a checksum -------------
    {
        auto ss = Ss58Decode(a);
        if (ss.ok && ss.account_id.size() == 32)
            return DecodedAddress{withType(AT::ACCOUNT_TYPE_POLKADOT, ss.account_id), AT::ACCOUNT_TYPE_POLKADOT, "polkadot"};
    }

    // ---- Solana: plain base58 of a 32-byte ed25519 key, no checksum ---------------------------
    // Never read from text that begins like another form's address and was refused as it (see `refusal` above), nor
    // from a text in one case but for at most one letter (see above: a mistyped bech32 address), unless the chain is named.
    if (refusal.empty() && a.size() >= 32 && a.size() <= 44) {
        bool ok = false; auto d = Base58Decode(a, ok);
        if (ok && d.size() == 32) {
            size_t lower = 0, upper = 0;
            for (char c : a) { lower += (c >= 'a' && c <= 'z'); upper += (c >= 'A' && c <= 'Z'); }
            if (std::min(lower, upper) > 1)
                return DecodedAddress{withType(AT::ACCOUNT_TYPE_SOLANA, d), AT::ACCOUNT_TYPE_SOLANA, "solana"};
            refused("read as a Solana key only with the chain named (--chain solana): a Solana key is written in upper and "
                    "lower case letters, and this text is in one case (but for at most one letter), as a mistyped Bitcoin "
                    "bech32 address is");
        }
    }

    // ---- Raw 64-hex public key → an ordinary ZooBC account (no checksum either: the same) -------
    if (refusal.empty() && isHex(a, 64))
        return DecodedAddress{withType(AT::ACCOUNT_TYPE_ZBC, hexBytes(a)), AT::ACCOUNT_TYPE_ZBC, "zoobc"};
    if (!refusal.empty()) return Error{ErrorCode::ValidationError, refusal};

    // ---- Cardano Byron (legacy, base58 of CBOR [tag 24 payload, crc]): no Shelley key account ----------------------
    {
        bool ok = false; auto raw = Base58Decode(a, ok);
        if (ok && raw.size() > 40 && raw[0] == 0x82 && raw[1] == 0xd8 && raw[2] == 0x18)
            return Error{ErrorCode::ValidationError, "a Cardano Byron (legacy) address: give the Shelley address (addr1…) of the account"};
    }
    if (!cardano_note.empty()) return Error{ErrorCode::ValidationError, cardano_note};

    return Error{ErrorCode::ValidationError,
                 "unrecognised address. Supported: ZooBC (ZBC_/ZBQ_/ZBS_), Bitcoin, Ethereum, Solana, "
                 "Polkadot, Cardano, Ripple, Tron, Tezos. Use --chain to force one."};
}

namespace {
// EIP-55: letters in both cases are a checksum (a letter is upper case where the matching nibble of keccak256 of the
// lower-case hex is 8 or more); all lower or all upper case is plain hex, with none. True when `digits` (40 hex) is in
// mixed case and the checksum does not match.
bool MixedCaseChecksumFails(const std::string& digits) {
    bool has_lower = false, has_upper = false;
    for (char c : digits) { has_lower = has_lower || (c >= 'a' && c <= 'f'); has_upper = has_upper || (c >= 'A' && c <= 'F'); }
    if (!has_lower || !has_upper) return false;
    std::string low;
    for (char c : digits) low.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    auto hash = Hash::Keccak256(std::vector<uint8_t>(low.begin(), low.end()));
    if (hash.IsErr() || hash.Value().size() < 20) return true;
    for (size_t i = 0; i < digits.size() && i < 40; ++i) {
        const char c = digits[i];
        if (!std::isalpha(static_cast<unsigned char>(c))) continue;
        const uint8_t nibble = (i % 2 == 0) ? (hash.Value()[i / 2] >> 4) : (hash.Value()[i / 2] & 0x0f);
        if ((nibble >= 8) != (c >= 'A' && c <= 'F')) return true;
    }
    return false;
}
}  // namespace

Result<DecodedAddress> DecodeAccountAddress(const std::string& input, AddressChain hint) {
    std::string a = input;
    a.erase(0, a.find_first_not_of(" \t\r\n"));
    if (auto e = a.find_last_not_of(" \t\r\n"); e != std::string::npos) a.erase(e + 1);
    auto refuse = [](const std::string& why) { return Error{ErrorCode::InvalidArgument, why}; };
    // A ZooBC form names an account only under ZBC (an account), ZBS (a dataset's address) or ZNK (the own account of the
    // node with that key hash: type 17, which receives nothing). Every prefix carries the same checksum, so a transaction id or a machine key decoded as 32 bytes of
    // an ordinary account that no key holds, or that pays a machine instead of its owner.
    const bool zooBC_hint = hint == AddressChain::ZooBC || hint == AddressChain::DataSet;
    if ((hint == AddressChain::Auto || zooBC_hint) && looksZbc(a)) {
        const std::string n = zbcSignificant(a);
        const std::string prefix = n.substr(0, 3);
        if (prefix == "ZTX") return refuse("ZTX_ is a transaction id, not an account");
        if (prefix == "ZBG") return refuse("ZBG_ is a gateway's machine key, not an account: pay its owner's ZBC_ address");
        if (prefix == "ZBR") return refuse("ZBR_ is a relay's machine key, not an account: pay its owner's ZBC_ address");
        if (prefix != "ZBC" && prefix != quantum_account::kTextPrefix && prefix != "ZBS" && prefix != "ZNK")
            return refuse("the prefix " + prefix + "_ names no account (accounts are ZBC_ and ZBQ_, datasets ZBS_, node keys ZNK_)");
    }
    if ((hint == AddressChain::Auto || zooBC_hint) && looksZbc(a) && zbcSignificant(a).substr(0, 3) == "ZNK") {
        auto named = DecodeAddress(a, hint);
        if (named.IsErr() || named.Value().account_type != AT::ACCOUNT_TYPE_ZBC) return named;
        const std::vector<uint8_t> key_hash(named.Value().address.begin() + 4, named.Value().address.end());
        return DecodedAddress{withType(AT::ACCOUNT_TYPE_NODE, key_hash), AT::ACCOUNT_TYPE_NODE, "zoobc"};
    }
    // 64 hex characters are a key or a hash: read as the account of that key only when the chain is said to be ZooBC.
    if (isHex(a, 64)) {
        if (hint == AddressChain::ZooBC)
            return DecodedAddress{withType(AT::ACCOUNT_TYPE_ZBC, hexBytes(a)), AT::ACCOUNT_TYPE_ZBC, "zoobc"};
        if (hint == AddressChain::Auto)
            return refuse("64 hex characters are a key or a hash, not an address: write the ZBC_ form, or say the chain "
                          "is ZooBC to pay the account of that key");
    }
    // An Ethereum address in mixed case carries its own checksum (EIP-55); one wrong character is caught here.
    if ((hint == AddressChain::Auto || hint == AddressChain::Ethereum) && a.size() == 42 && a[0] == '0' &&
        (a[1] == 'x' || a[1] == 'X') && isHex(a.substr(2), 40) && MixedCaseChecksumFails(a.substr(2)))
        return refuse("the Ethereum address is in mixed case, so it carries an EIP-55 checksum, and the checksum does "
                      "not match: a character is wrong");
    return DecodeAddress(a, hint);
}

}  // namespace crypto
}  // namespace zoobc
