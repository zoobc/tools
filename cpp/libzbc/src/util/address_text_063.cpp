// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// CONSENSUS. FROZEN. Only two rules may call this file: token_name_not_address (TransactionUtil::HasValidTokenNameShape)
// and bridge_withdrawal_credit (the withdrawal destination check of TransactionValidator and bridge_rules).
//
// Both rules judge address text inside a block. Rule token_name_not_address (owner decision 11 of 2026-10-30, D21; active
// from height 0 on both chains) refuses an IssueToken name that the node's address parser reads as an address, at
// admission and in the executor. Rule bridge_withdrawal_credit refuses a withdrawal whose destination its chain cannot be
// paid at. Which text passes decides which blocks are valid, so it must be the same on every node at every height: a 0.6.3
// node (the devnet runs 0.6.3+2a5d1c40) and a 0.6.4 node judging one transaction differently is a fork. Join 4 of 0.6.4
// found exactly that: the address decoder of the API and the tools (src/crypto/address_decode.cpp) had learnt Cardano's
// other address kinds, and its new prefix checks refused early names that 0.6.3 reads as a Solana key.
//
// So neither rule reads that decoder any more; it is free to learn new formats and give better sentences. They read this
// file: release 0.6.3's (commit 2a5d1c40) crypto::DecodeAddress, with no chain hint, and crypto::BridgeDestinationProblem,
// with every helper they call, each copied line for line from 2a5d1c40's sources (every part below names its file and
// lines). Only the namespace and the local types and constants the released code names are written here, with the
// released values. What the two decisions still take from outside is standard primitives: SHA-256 and SHA3-256 (OpenSSL
// EVP), BLAKE2b-512 (libsodium) and the C library's character classes in the "C" locale; Keccak-256 is copied too. Test
// AddressText063 pins the primitives with known answers and holds both decisions to the answers 0.6.3's own build gave
// on a recorded set of structured texts; the differential run of the 0.6.4 report compared them on over a million.
//
// Never edit it. A change to which text either rule refuses is a consensus change: a release that wants one adds a rule
// and a second reading beside this one, chosen by that rule's height.
#include "zoobc/util/address_text_063.h"

#include <algorithm>
#include <array>
#include <cctype>
#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

#include <openssl/evp.h>
#include <sodium.h>

#include "zoobc/common/error.h"
#include "zoobc/common/result.h"

namespace zoobc {
namespace util {
namespace address_text_063 {
namespace {

// ---- the types and constants the released code names, as 0.6.3 has them -----------------------------------------------
struct AT {   // util::TransactionUtil's account types (include/zoobc/util/transaction_util.h at 2a5d1c40)
    static constexpr int32_t ACCOUNT_TYPE_ZBC = 0;
    static constexpr int32_t ACCOUNT_TYPE_BTC = 1;
    static constexpr int32_t ACCOUNT_TYPE_ESTONIA_EID = 3;
    static constexpr int32_t ACCOUNT_TYPE_ETH = 4;
    static constexpr int32_t ACCOUNT_TYPE_BTC_P2PKH = 5;
    static constexpr int32_t ACCOUNT_TYPE_BTC_P2SH = 6;
    static constexpr int32_t ACCOUNT_TYPE_BTC_P2WPKH = 7;
    static constexpr int32_t ACCOUNT_TYPE_BTC_P2WSH = 8;
    static constexpr int32_t ACCOUNT_TYPE_BTC_P2TR = 9;
    static constexpr int32_t ACCOUNT_TYPE_DATASET = 10;
    static constexpr int32_t ACCOUNT_TYPE_SOLANA = 11;
    static constexpr int32_t ACCOUNT_TYPE_POLKADOT = 12;
    static constexpr int32_t ACCOUNT_TYPE_CARDANO = 13;
    static constexpr int32_t ACCOUNT_TYPE_RIPPLE = 14;
    static constexpr int32_t ACCOUNT_TYPE_TRON = 15;
    static constexpr int32_t ACCOUNT_TYPE_TEZOS = 16;
};
enum class AddressChain {   // include/zoobc/crypto/address_decode.h at 2a5d1c40
    Auto = 0, ZooBC, Bitcoin, Ethereum, Solana, Polkadot, Cardano, Ripple, Tron, Tezos, DataSet
};
struct DecodedAddress {     // include/zoobc/crypto/address_decode.h at 2a5d1c40
    std::vector<uint8_t> address;   ///< 36 bytes: 4-byte LE type prefix + payload
    int32_t account_type = 0;
    std::string chain;              ///< "solana", "bitcoin-p2wpkh", … for display
};
struct Ss58Decoded {        // include/zoobc/crypto/ss58.h at 2a5d1c40
    bool ok = false;
    std::string error;
    uint16_t prefix = 0;
    std::vector<uint8_t> account_id;   // 32 bytes
};
struct Bech32Segwit {       // include/zoobc/crypto/bitcoin_transaction.h at 2a5d1c40
    uint8_t witness_version = 0;
    std::vector<uint8_t> program;
};
enum class BitcoinAddressScriptType : uint8_t {   // include/zoobc/crypto/bitcoin_signature.h at 2a5d1c40
    P2PKH = 0,
    P2SH = 1,
    P2WPKH = 2,
    P2WSH = 3,
    P2TR = 4,
};
struct BitcoinDecodedAddress {                    // include/zoobc/crypto/bitcoin_signature.h at 2a5d1c40
    BitcoinAddressScriptType script_type;
    std::vector<uint8_t> payload;  // 20-byte hash/program, or 32-byte witness program
};
struct Hash {               // the three of include/zoobc/crypto/hash.h's functions the decisions call
    static Result<std::vector<uint8_t>> Keccak256(const std::vector<uint8_t>& data);
    static Result<std::vector<uint8_t>> SHA256(const std::vector<uint8_t>& data);
    static Result<std::vector<uint8_t>> DoubleSHA256(const std::vector<uint8_t>& data);
};
struct ZoobcAddress {       // the one of include/zoobc/crypto/slip10.h's functions the decisions call
    static Result<std::vector<uint8_t>> Decode(const std::string& address);
};
struct BitcoinSignature {   // the two of include/zoobc/crypto/bitcoin_signature.h's functions the decisions call
    static Result<std::vector<uint8_t>> Base58CheckDecode(const std::string& encoded);
    static Result<BitcoinDecodedAddress> DecodeAddressWithType(const std::string& address);
};
Ss58Decoded Ss58Decode(const std::string& address);
std::vector<uint8_t> Base58Decode(const std::string& s, bool& ok);
Result<Bech32Segwit> Bech32SegwitDecode(const std::string& address);

// ---- src/crypto/hash.cpp at 2a5d1c40, lines 25-33 (verbatim) ----
constexpr uint64_t kKeccakRC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

// ---- src/crypto/hash.cpp at 2a5d1c40, lines 35-37 (verbatim) ----
constexpr int kKeccakRotc[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};

// ---- src/crypto/hash.cpp at 2a5d1c40, lines 39-41 (verbatim) ----
constexpr int kKeccakPiln[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

// ---- src/crypto/hash.cpp at 2a5d1c40, lines 43-45 (verbatim) ----
inline uint64_t Rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

// ---- src/crypto/hash.cpp at 2a5d1c40, lines 47-84 (verbatim) ----
void KeccakF1600(uint64_t st[25]) {
    for (int round = 0; round < 24; ++round) {
        uint64_t bc[5];

        // Theta
        for (int i = 0; i < 5; ++i) {
            bc[i] = st[i] ^ st[i + 5] ^ st[i + 10] ^ st[i + 15] ^ st[i + 20];
        }
        for (int i = 0; i < 5; ++i) {
            uint64_t t = bc[(i + 4) % 5] ^ Rotl64(bc[(i + 1) % 5], 1);
            for (int j = 0; j < 25; j += 5) {
                st[j + i] ^= t;
            }
        }

        // Rho and Pi
        uint64_t t = st[1];
        for (int i = 0; i < 24; ++i) {
            int j = kKeccakPiln[i];
            uint64_t tmp = st[j];
            st[j] = Rotl64(t, kKeccakRotc[i]);
            t = tmp;
        }

        // Chi
        for (int j = 0; j < 25; j += 5) {
            for (int i = 0; i < 5; ++i) {
                bc[i] = st[j + i];
            }
            for (int i = 0; i < 5; ++i) {
                st[j + i] ^= (~bc[(i + 1) % 5]) & bc[(i + 2) % 5];
            }
        }

        // Iota
        st[0] ^= kKeccakRC[round];
    }
}

// ---- src/crypto/hash.cpp at 2a5d1c40, lines 86-117 (verbatim) ----
// Keccak-256: rate = 136 bytes (1088 bits), capacity = 512 bits, output = 32 bytes.
std::vector<uint8_t> Keccak256Raw(const uint8_t* in, size_t inlen) {
    constexpr size_t kRate = 136;
    uint64_t st[25] = {0};
    auto* state_bytes = reinterpret_cast<uint8_t*>(st);

    size_t offset = 0;
    while (inlen >= kRate) {
        for (size_t k = 0; k < kRate; ++k) {
            state_bytes[k] ^= in[offset + k];
        }
        KeccakF1600(st);
        offset += kRate;
        inlen -= kRate;
    }

    // Final partial block with pad10*1 padding (Keccak suffix 0x01).
    uint8_t block[kRate] = {0};
    for (size_t k = 0; k < inlen; ++k) {
        block[k] = in[offset + k];
    }
    block[inlen] ^= 0x01;
    block[kRate - 1] ^= 0x80;
    for (size_t k = 0; k < kRate; ++k) {
        state_bytes[k] ^= block[k];
    }
    KeccakF1600(st);

    std::vector<uint8_t> out(32);
    std::memcpy(out.data(), state_bytes, 32);
    return out;
}

// ---- src/crypto/hash.cpp at 2a5d1c40, lines 246-251 (verbatim) ----
Result<std::vector<uint8_t>> Hash::Keccak256(const std::vector<uint8_t>& data) {
    // Self-contained Keccak-256 (see anonymous-namespace note above): OpenSSL's
    // default provider does not expose the pre-NIST Keccak-256 that Ethereum
    // uses, so we compute it directly rather than via EVP_MD_fetch.
    return Keccak256Raw(data.data(), data.size());
}

// ---- src/crypto/hash.cpp at 2a5d1c40, lines 253-285 (verbatim) ----
Result<std::vector<uint8_t>> Hash::SHA256(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> hash(32);  // SHA256 produces 32 bytes

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        return ZOOBC_ERROR(ErrorCode::CryptoError, "Failed to create EVP_MD_CTX");
    }

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        return ZOOBC_ERROR(ErrorCode::CryptoError, "Failed to initialize SHA256 digest");
    }

    if (EVP_DigestUpdate(ctx, data.data(), data.size()) != 1) {
        EVP_MD_CTX_free(ctx);
        return ZOOBC_ERROR(ErrorCode::CryptoError, "Failed to update SHA256 digest");
    }

    unsigned int hash_len = 0;
    if (EVP_DigestFinal_ex(ctx, hash.data(), &hash_len) != 1) {
        EVP_MD_CTX_free(ctx);
        return ZOOBC_ERROR(ErrorCode::CryptoError, "Failed to finalize SHA256 digest");
    }

    EVP_MD_CTX_free(ctx);

    if (hash_len != 32) {
        return ZOOBC_ERROR(ErrorCode::CryptoError,
                           "Unexpected SHA256 hash length: " + std::to_string(hash_len));
    }

    return hash;
}

// ---- src/crypto/hash.cpp at 2a5d1c40, lines 292-299 (verbatim) ----
Result<std::vector<uint8_t>> Hash::DoubleSHA256(const std::vector<uint8_t>& data) {
    auto first_hash_result = SHA256(data);
    if (first_hash_result.IsErr()) {
        return first_hash_result;
    }

    return SHA256(first_hash_result.Value());
}

// ---- src/crypto/slip10.cpp at 2a5d1c40, lines 56-91 (verbatim) ----
// Base32 decoding
Result<std::vector<uint8_t>> Base32Decode(const std::string& encoded) {
    std::vector<uint8_t> result;
    result.reserve((encoded.size() * 5) / 8);

    uint32_t buffer = 0;
    int bits = 0;

    for (char c : encoded) {
        // Skip underscores
        if (c == '_') continue;

        // Find character in alphabet
        int value = -1;
        if (c >= 'A' && c <= 'Z') {
            value = c - 'A';
        } else if (c >= '2' && c <= '7') {
            value = 26 + (c - '2');
        }

        if (value == -1) {
            return Result<std::vector<uint8_t>>(
                Error(ErrorCode::InvalidArgument, std::string("Invalid Base32 character: ") + c));
        }

        buffer = (buffer << 5) | value;
        bits += 5;

        if (bits >= 8) {
            bits -= 8;
            result.push_back((buffer >> bits) & 0xFF);
        }
    }

    return Result<std::vector<uint8_t>>(std::move(result));
}

// ---- src/crypto/slip10.cpp at 2a5d1c40, lines 692-768 (verbatim) ----
Result<std::vector<uint8_t>> ZoobcAddress::Decode(const std::string& address) {
    // ZooBC address format: PREFIX_SEG1_SEG2_SEG3_SEG4_SEG5_SEG6_SEG7
    // Canonical form: 66 characters (3 prefix + 1 sep + 56 base32 + 6 seps).
    //
    // Only the 59 SIGNIFICANT characters matter: the 3-letter prefix and the 56 base32 characters.
    // Everything between them is cosmetic — '_' and '-' (interchangeably, mixed), and whitespace,
    // which a line-wrapped paste or a chat client routinely inserts — and a form with no separators
    // at all is the same address. This is the rule the wallet applies before it decodes (strip
    // [-_\s], uppercase, then length + prefix + checksum); a string the wallet accepts must not be
    // refused one hop later by the node or a tool. Validity is still gated by the body length (56)
    // and the checksum, so no extra strings become valid beyond the same address written another way.
    std::string norm;
    norm.reserve(address.size());
    for (char c : address) {
        if (c == '_' || c == '-' || std::isspace(static_cast<unsigned char>(c))) continue;
        norm += static_cast<char>(std::toupper(static_cast<unsigned char>(c)));
    }

    if (norm.length() < 3) {
        return Result<std::vector<uint8_t>>(
            Error(ErrorCode::InvalidArgument, "Address too short"));
    }

    std::string prefix = norm.substr(0, 3);
    std::string b32_encoded = norm.substr(3);

    // Should be exactly 56 Base32 characters
    if (b32_encoded.length() != 56) {
        return Result<std::vector<uint8_t>>(
            Error(ErrorCode::InvalidArgument, "Invalid address encoding"));
    }

    // Decode from Base32
    auto decode_result = Base32Decode(b32_encoded);
    if (!decode_result.IsOk()) {
        return decode_result;
    }

    auto buffer = decode_result.Value();
    if (buffer.size() != 35) {
        return Result<std::vector<uint8_t>>(
            Error(ErrorCode::InvalidArgument, "Address must decode to 35 bytes"));
    }

    // Extract public key and checksum
    std::vector<uint8_t> public_key(buffer.begin(), buffer.begin() + 32);
    std::array<uint8_t, 3> input_checksum;
    for (int i = 0; i < 3; i++) {
        input_checksum[i] = buffer[32 + i];
    }

    // Recompute checksum to validate
    std::vector<uint8_t> verify_buffer(35);
    std::copy(public_key.begin(), public_key.end(), verify_buffer.begin());
    for (int i = 0; i < 3; i++) {
        verify_buffer[32 + i] = static_cast<uint8_t>(prefix[i]);
    }

    // Compute SHA3-256 checksum
    std::array<uint8_t, 32> hash;
    EVP_MD_CTX* mdctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(mdctx, EVP_sha3_256(), nullptr);
    EVP_DigestUpdate(mdctx, verify_buffer.data(), verify_buffer.size());
    unsigned int hash_len = 0;
    EVP_DigestFinal_ex(mdctx, hash.data(), &hash_len);
    EVP_MD_CTX_free(mdctx);

    // Verify checksum
    for (int i = 0; i < 3; i++) {
        if (hash[i] != input_checksum[i]) {
            return Result<std::vector<uint8_t>>(
                Error(ErrorCode::CryptoError, "Address checksum validation failed"));
        }
    }

    return Result<std::vector<uint8_t>>(std::move(public_key));
}

// ---- src/crypto/bitcoin_signature.cpp at 2a5d1c40, lines 20-20 (verbatim) ----
constexpr uint32_t BECH32M_CONST = 0x2BC830A3;

// ---- src/crypto/bitcoin_signature.cpp at 2a5d1c40, lines 21-21 (verbatim) ----
constexpr const char* BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";

// ---- src/crypto/bitcoin_signature.cpp at 2a5d1c40, lines 23-26 (verbatim) ----
struct SegwitDecodedAddress {
    uint8_t witness_version;
    std::vector<uint8_t> program;
};

// ---- src/crypto/bitcoin_signature.cpp at 2a5d1c40, lines 28-34 (verbatim) ----
int Bech32CharToValue(char c) {
    const char* p = std::strchr(BECH32_CHARSET, c);
    if (!p) {
        return -1;
    }
    return static_cast<int>(p - BECH32_CHARSET);
}

// ---- src/crypto/bitcoin_signature.cpp at 2a5d1c40, lines 36-52 (verbatim) ----
uint32_t Bech32Polymod(const std::vector<uint8_t>& values) {
    uint32_t chk = 1;
    static const uint32_t GEN[5] = {
        0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3
    };
    for (uint8_t v : values) {
        uint32_t top = chk >> 25;
        chk = (chk & 0x1FFFFFF) << 5;
        chk ^= v;
        for (int i = 0; i < 5; i++) {
            if ((top >> i) & 1U) {
                chk ^= GEN[i];
            }
        }
    }
    return chk;
}

// ---- src/crypto/bitcoin_signature.cpp at 2a5d1c40, lines 54-65 (verbatim) ----
std::vector<uint8_t> Bech32HrpExpand(const std::string& hrp) {
    std::vector<uint8_t> ret;
    ret.reserve(hrp.size() * 2 + 1);
    for (unsigned char c : hrp) {
        ret.push_back(static_cast<uint8_t>(c >> 5));
    }
    ret.push_back(0);
    for (unsigned char c : hrp) {
        ret.push_back(static_cast<uint8_t>(c & 31));
    }
    return ret;
}

// ---- src/crypto/bitcoin_signature.cpp at 2a5d1c40, lines 67-99 (verbatim) ----
Result<std::vector<uint8_t>> ConvertBits(
    const std::vector<uint8_t>& in,
    int from_bits,
    int to_bits,
    bool pad) {
    int acc = 0;
    int bits = 0;
    const int maxv = (1 << to_bits) - 1;
    std::vector<uint8_t> out;
    out.reserve((in.size() * from_bits + to_bits - 1) / to_bits);

    for (uint8_t value : in) {
        if (value >> from_bits) {
            return Error{ErrorCode::InvalidArgument, "Invalid value for convertbits"};
        }
        acc = (acc << from_bits) | value;
        bits += from_bits;
        while (bits >= to_bits) {
            bits -= to_bits;
            out.push_back(static_cast<uint8_t>((acc >> bits) & maxv));
        }
    }

    if (pad) {
        if (bits) {
            out.push_back(static_cast<uint8_t>((acc << (to_bits - bits)) & maxv));
        }
    } else if (bits >= from_bits || ((acc << (to_bits - bits)) & maxv)) {
        return Error{ErrorCode::InvalidArgument, "Invalid padding in convertbits"};
    }

    return out;
}

// ---- src/crypto/bitcoin_signature.cpp at 2a5d1c40, lines 101-192 (verbatim) ----
Result<SegwitDecodedAddress> DecodeBech32SegwitAddress(const std::string& address) {
    bool has_lower = false;
    bool has_upper = false;
    for (unsigned char c : address) {
        if (std::isalpha(c)) {
            has_lower = has_lower || std::islower(c);
            has_upper = has_upper || std::isupper(c);
        }
    }
    if (has_lower && has_upper) {
        return Error{ErrorCode::InvalidArgument, "Invalid Bech32: mixed case"};
    }

    std::string addr;
    addr.reserve(address.size());
    for (unsigned char c : address) {
        addr.push_back(static_cast<char>(std::tolower(c)));
    }

    if (addr.size() < 14 || addr.size() > 90) {
        return Error{ErrorCode::InvalidArgument, "Invalid Bech32: length"};
    }

    size_t sep_pos = addr.rfind('1');
    if (sep_pos == std::string::npos || sep_pos < 1 || sep_pos + 7 > addr.size()) {
        return Error{ErrorCode::InvalidArgument, "Invalid Bech32: missing separator or checksum"};
    }

    std::string hrp = addr.substr(0, sep_pos);
    std::string data_part = addr.substr(sep_pos + 1);

    if (hrp != "bc" && hrp != "tb" && hrp != "bcrt") {
        return Error{ErrorCode::InvalidArgument, "Invalid Bech32 HRP"};
    }

    std::vector<uint8_t> data;
    data.reserve(data_part.size());
    for (char c : data_part) {
        int v = Bech32CharToValue(c);
        if (v < 0) {
            return Error{ErrorCode::InvalidArgument, "Invalid Bech32 character"};
        }
        data.push_back(static_cast<uint8_t>(v));
    }

    std::vector<uint8_t> values = Bech32HrpExpand(hrp);
    values.insert(values.end(), data.begin(), data.end());
    uint32_t chk = Bech32Polymod(values);
    bool is_bech32 = (chk == 1);
    bool is_bech32m = (chk == BECH32M_CONST);
    if (!is_bech32 && !is_bech32m) {
        return Error{ErrorCode::InvalidArgument, "Invalid Bech32 checksum"};
    }

    if (data.size() < 7) {
        return Error{ErrorCode::InvalidArgument, "Invalid Bech32: data too short"};
    }

    std::vector<uint8_t> payload(data.begin(), data.end() - 6);
    if (payload.empty()) {
        return Error{ErrorCode::InvalidArgument, "Invalid Bech32: empty payload"};
    }

    uint8_t witness_version = payload[0];
    if (witness_version > 16) {
        return Error{ErrorCode::InvalidArgument, "Invalid SegWit witness version"};
    }

    // BIP350: v0 uses bech32, v1+ uses bech32m.
    if (witness_version == 0 && !is_bech32) {
        return Error{ErrorCode::InvalidArgument, "Invalid Bech32 encoding for v0 witness program"};
    }
    if (witness_version != 0 && !is_bech32m) {
        return Error{ErrorCode::InvalidArgument, "Invalid Bech32m encoding for v1+ witness program"};
    }

    std::vector<uint8_t> program_5(payload.begin() + 1, payload.end());
    auto program_result = ConvertBits(program_5, 5, 8, false);
    if (program_result.IsErr()) {
        return Error{program_result.GetError()};
    }
    std::vector<uint8_t> program = program_result.Value();

    if (program.size() < 2 || program.size() > 40) {
        return Error{ErrorCode::InvalidArgument, "Invalid SegWit program length"};
    }
    if (witness_version == 0 && program.size() != 20 && program.size() != 32) {
        return Error{ErrorCode::InvalidArgument, "Invalid v0 witness program length"};
    }

    return SegwitDecodedAddress{witness_version, std::move(program)};
}

// ---- src/crypto/bitcoin_signature.cpp at 2a5d1c40, lines 204-213 (verbatim) ----
// Public wrapper over the bech32/bech32m segwit decoder above, so the shared address decoder can
// reuse it instead of carrying a second copy.
Result<Bech32Segwit> Bech32SegwitDecode(const std::string& address) {
    auto d = DecodeBech32SegwitAddress(address);
    if (d.IsErr()) return Error{d.GetError()};
    Bech32Segwit out;
    out.witness_version = d.Value().witness_version;
    out.program = d.Value().program;
    return out;
}

// ---- src/crypto/bitcoin_signature.cpp at 2a5d1c40, lines 217-218 (verbatim) ----
static const char* BASE58_ALPHABET =
    "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// ---- src/crypto/bitcoin_signature.cpp at 2a5d1c40, lines 603-668 (verbatim) ----
Result<std::vector<uint8_t>> BitcoinSignature::Base58CheckDecode(const std::string& encoded) {
    if (encoded.empty()) {
        return Error{ErrorCode::InvalidArgument, "Empty Base58 string"};
    }

    // Count leading '1's
    size_t leading_ones = 0;
    for (char c : encoded) {
        if (c == '1') {
            leading_ones++;
        } else {
            break;
        }
    }

    // Decode Base58
    std::vector<uint8_t> bytes;
    for (char c : encoded) {
        const char* p = std::strchr(BASE58_ALPHABET, c);
        if (!p) {
            return Error{ErrorCode::InvalidArgument, "Invalid Base58 character"};
        }

        uint32_t carry = static_cast<uint32_t>(p - BASE58_ALPHABET);
        for (auto& byte : bytes) {
            carry += static_cast<uint32_t>(byte) * 58;
            byte = carry & 0xFF;
            carry >>= 8;
        }
        while (carry > 0) {
            bytes.push_back(carry & 0xFF);
            carry >>= 8;
        }
    }

    // Add leading zeros
    bytes.insert(bytes.end(), leading_ones, 0);

    // Reverse
    std::reverse(bytes.begin(), bytes.end());

    // Verify checksum
    if (bytes.size() < 4) {
        return Error{ErrorCode::InvalidArgument, "Base58Check data too short"};
    }

    std::vector<uint8_t> data(bytes.begin(), bytes.end() - 4);
    std::vector<uint8_t> checksum(bytes.end() - 4, bytes.end());

    auto hash1 = Hash::SHA256(data);
    if (hash1.IsErr()) {
        return Error{hash1.GetError()};
    }
    auto hash2 = Hash::SHA256(hash1.Value());
    if (hash2.IsErr()) {
        return Error{hash2.GetError()};
    }

    for (int i = 0; i < 4; ++i) {
        if (hash2.Value()[i] != checksum[i]) {
            return Error{ErrorCode::InvalidArgument, "Invalid Base58Check checksum"};
        }
    }

    return data;
}

// ---- src/crypto/bitcoin_signature.cpp at 2a5d1c40, lines 961-1033 (verbatim) ----
Result<BitcoinDecodedAddress> BitcoinSignature::DecodeAddressWithType(const std::string& address) {
    if (address.empty()) {
        return Error{ErrorCode::InvalidArgument, "Empty address"};
    }

    // Check for Bech32/Bech32m address (bc1..., tb1..., bcrt1...)
    if (address.size() >= 3) {
        std::string prefix;
        prefix.reserve(5);
        for (size_t i = 0; i < std::min<size_t>(5, address.size()); i++) {
            prefix.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(address[i]))));
        }
        if (prefix.rfind("bc1", 0) == 0 || prefix.rfind("tb1", 0) == 0 || prefix.rfind("bcrt1", 0) == 0) {
            auto decoded = DecodeBech32SegwitAddress(address);
            if (decoded.IsErr()) {
                return Error{decoded.GetError()};
            }
            auto segwit = decoded.Value();

            if (segwit.witness_version == 0) {
                if (segwit.program.size() == 20) {
                    return BitcoinDecodedAddress{BitcoinAddressScriptType::P2WPKH, std::move(segwit.program)};
                }
                if (segwit.program.size() == 32) {
                    return BitcoinDecodedAddress{BitcoinAddressScriptType::P2WSH, std::move(segwit.program)};
                }
                return Error{ErrorCode::InvalidArgument, "Unsupported v0 witness program length"};
            }

            if (segwit.witness_version == 1) {
                if (segwit.program.size() != 32) {
                    return Error{ErrorCode::InvalidArgument, "Unsupported v1 witness program length"};
                }
                return BitcoinDecodedAddress{BitcoinAddressScriptType::P2TR, std::move(segwit.program)};
            }

            return Error{ErrorCode::InvalidArgument, "Unsupported witness version"};
        }
    }

    // Decode Base58Check
    auto decode_result = Base58CheckDecode(address);
    if (decode_result.IsErr()) {
        return Error{decode_result.GetError()};
    }

    auto& data = decode_result.Value();

    if (data.size() != 21) {
        return Error{ErrorCode::InvalidArgument,
            "Invalid address length: expected 21, got " + std::to_string(data.size())};
    }

    uint8_t version = data[0];

    // Mainnet: 0x00 (P2PKH), 0x05 (P2SH)
    // Testnet: 0x6F (P2PKH), 0xC4 (P2SH)
    if (version == 0x00 || version == 0x6F) {
        return BitcoinDecodedAddress{
            BitcoinAddressScriptType::P2PKH,
            std::vector<uint8_t>(data.begin() + 1, data.end())
        };
    }
    if (version == 0x05 || version == 0xC4) {
        return BitcoinDecodedAddress{
            BitcoinAddressScriptType::P2SH,
            std::vector<uint8_t>(data.begin() + 1, data.end())
        };
    }

    return Error{ErrorCode::InvalidArgument,
        "Unknown address version: " + std::to_string(version)};
}

// ---- src/crypto/ss58.cpp at 2a5d1c40, lines 9-9 (verbatim) ----
static const char* B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// ---- src/crypto/ss58.cpp at 2a5d1c40, lines 25-40 (verbatim) ----
bool base58Decode(const std::string& s, std::vector<uint8_t>& out) {
    size_t ones = 0;
    for (char c : s) { if (c == '1') ones++; else break; }
    std::vector<uint8_t> bytes;              // big-endian byte accumulation
    for (char c : s) {
        const char* p = nullptr;
        for (const char* q = B58; *q; ++q) if (*q == c) { p = q; break; }
        if (!p) return false;
        uint32_t carry = (uint32_t)(p - B58);
        for (auto& b : bytes) { carry += (uint32_t)b * 58; b = carry & 0xff; carry >>= 8; }
        while (carry) { bytes.push_back(carry & 0xff); carry >>= 8; }
    }
    out.assign(ones, 0);
    for (auto it = bytes.rbegin(); it != bytes.rend(); ++it) out.push_back(*it);
    return true;
}

// ---- src/crypto/ss58.cpp at 2a5d1c40, lines 42-47 (verbatim) ----
// blake2b-512(in) via libsodium (crypto_generichash IS blake2b); returns 64 bytes.
std::vector<uint8_t> blake2b512(const std::vector<uint8_t>& in) {
    std::vector<uint8_t> out(64);
    crypto_generichash_blake2b(out.data(), out.size(), in.data(), in.size(), nullptr, 0);
    return out;
}

// ---- src/crypto/ss58.cpp at 2a5d1c40, lines 49-56 (verbatim) ----
// SS58 checksum: first 2 bytes of blake2b-512("SS58PRE" || prefix_bytes || payload).
std::vector<uint8_t> ss58Checksum(const std::vector<uint8_t>& prefix_and_payload) {
    static const uint8_t PRE[7] = {'S','S','5','8','P','R','E'};
    std::vector<uint8_t> buf(PRE, PRE + 7);
    buf.insert(buf.end(), prefix_and_payload.begin(), prefix_and_payload.end());
    auto h = blake2b512(buf);
    return {h.begin(), h.begin() + 2};
}

// ---- src/crypto/ss58.cpp at 2a5d1c40, lines 63-67 (verbatim) ----
std::vector<uint8_t> Base58Decode(const std::string& s, bool& ok) {
    std::vector<uint8_t> out;
    ok = base58Decode(s, out);
    return out;
}

// ---- src/crypto/ss58.cpp at 2a5d1c40, lines 80-94 (verbatim) ----
Ss58Decoded Ss58Decode(const std::string& address) {
    Ss58Decoded r;
    std::vector<uint8_t> raw;
    if (!base58Decode(address, raw)) { r.error = "invalid base58"; return r; }
    // single-byte prefix + 32-byte AccountId + 2-byte checksum
    if (raw.size() != 1 + 32 + 2) { r.error = "unexpected SS58 length (expect 35-byte AccountId form)"; return r; }
    if (raw[0] & 0x40) { r.error = "two-byte SS58 prefix not supported"; return r; }
    std::vector<uint8_t> prefix_and_payload(raw.begin(), raw.begin() + 1 + 32);
    auto want = ss58Checksum(prefix_and_payload);
    if (raw[33] != want[0] || raw[34] != want[1]) { r.error = "bad SS58 checksum"; return r; }
    r.prefix = raw[0];
    r.account_id.assign(raw.begin() + 1, raw.begin() + 1 + 32);
    r.ok = true;
    return r;
}

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 21-30 (verbatim) ----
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

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 32-36 (verbatim) ----
bool isHex(const std::string& s, size_t n) {
    if (s.size() != n) return false;
    for (char c : s) if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    return true;
}

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 38-44 (verbatim) ----
std::vector<uint8_t> hexBytes(const std::string& s) {
    std::vector<uint8_t> out;
    out.reserve(s.size() / 2);
    for (size_t i = 0; i + 1 < s.size(); i += 2)
        out.push_back(static_cast<uint8_t>(std::stoul(s.substr(i, 2), nullptr, 16)));
    return out;
}

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 46-60 (verbatim) ----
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

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 62-76 (verbatim) ----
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

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 78-85 (verbatim) ----
// A ZooBC identifier is 59 significant characters — a 3-letter prefix and 56 of base32 — and
// everything else in the written form is cosmetic: '_' and '-' (interchangeably, mixed) and
// whitespace from a line-wrapped paste; a form with no separator at all is the same identifier.
// That is the wallet's rule and ZoobcAddress::Decode's, and detection has to agree with it, or a
// spelling the wallet accepts is refused as "unrecognised" here while the same string decodes one
// call deeper — and a ZBS address typed as a ZBC account because only its prefix check looked at
// the separator.
bool zbcSeparator(char c) { return c == '_' || c == '-'; }

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 87-94 (verbatim) ----
std::string zbcSignificant(const std::string& a) {
    std::string n;
    for (char c : a) {
        if (zbcSeparator(c) || std::isspace(static_cast<unsigned char>(c))) continue;
        n.push_back(static_cast<char>(std::toupper(static_cast<unsigned char>(c))));
    }
    return n;
}

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 96-99 (verbatim) ----
bool zbcPrefixIs(const std::string& a, const char* p) {
    const std::string n = zbcSignificant(a);   // the prefix is the first three significant characters
    return n.size() >= 3 && n[0] == p[0] && n[1] == p[1] && n[2] == p[2];
}

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 101-112 (verbatim) ----
// Shape only (Decode verifies): PREFIX then a separator, or — with no separator at all — 59
// significant characters that are all base32 after an account prefix. The bare form is gated on
// ZBC/ZBS because without a separator nothing else marks the string as ZooBC; the checksum decides.
bool looksZbc(const std::string& a) {
    if (a.size() > 4 && zbcSeparator(a[3])) return true;
    const std::string n = zbcSignificant(a);
    if (n.size() != 59 || !(n.compare(0, 3, "ZBC") == 0 || n.compare(0, 3, "ZBS") == 0)) return false;
    static const char* kAlphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    for (size_t i = 3; i < n.size(); i++)
        if (n[i] == '\0' || std::strchr(kAlphabet, n[i]) == nullptr) return false;
    return true;
}

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 114-121 (verbatim) ----
Result<DecodedAddress> zbcForm(const std::string& a) {
    auto dec = ZoobcAddress::Decode(a);
    if (dec.IsErr()) return Error{ErrorCode::ValidationError, "invalid ZooBC address checksum"};
    // ZBS_ is a DataSet object's own fundable address: type 10, so a transfer credits the dataset's
    // storage balance rather than a same-bytes ordinary account.
    const int32_t type = zbcPrefixIs(a, "ZBS") ? AT::ACCOUNT_TYPE_DATASET : AT::ACCOUNT_TYPE_ZBC;
    return DecodedAddress{withType(type, dec.Value()), type, type == AT::ACCOUNT_TYPE_DATASET ? "dataset" : "zoobc"};
}

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 125-139 (verbatim) ----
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

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 141-161 (verbatim) ----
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
        default:                           return "type " + std::to_string(t);
    }
}

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 164-190 (verbatim) ----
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

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 192-209 (verbatim) ----
// The chain an account type is written in, for a hint the detected address must agree with.
static AddressChain ChainOfType(int32_t t) {
    switch (t) {
        case AT::ACCOUNT_TYPE_ZBC:        return AddressChain::ZooBC;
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

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 211-220 (verbatim) ----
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

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 222-222 (verbatim) ----
static Result<DecodedAddress> DetectAddress(const std::string& a);

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 224-256 (verbatim) ----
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

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 258-357 (verbatim) ----
static Result<DecodedAddress> DetectAddress(const std::string& a) {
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
            if (d.IsErr()) return Error{ErrorCode::ValidationError, "invalid Bitcoin bech32 address"};
            const auto& v = d.Value();
            if (v.witness_version == 0 && v.program.size() == 20)
                return DecodedAddress{withType(AT::ACCOUNT_TYPE_BTC_P2WPKH, v.program), AT::ACCOUNT_TYPE_BTC_P2WPKH, "bitcoin-p2wpkh"};
            if (v.witness_version == 0 && v.program.size() == 32)
                return DecodedAddress{withType(AT::ACCOUNT_TYPE_BTC_P2WSH, v.program), AT::ACCOUNT_TYPE_BTC_P2WSH, "bitcoin-p2wsh"};
            if (v.witness_version == 1 && v.program.size() == 32)
                return DecodedAddress{withType(AT::ACCOUNT_TYPE_BTC_P2TR, v.program), AT::ACCOUNT_TYPE_BTC_P2TR, "bitcoin-taproot"};
            return Error{ErrorCode::ValidationError, "unsupported Bitcoin witness program"};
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

    // ---- Cardano: plain bech32 "addr", 0x61 enterprise header + 28-byte blake2b-224 key hash ---
    if (a.size() > 5 && (a.compare(0, 5, "addr1") == 0 || a.compare(0, 5, "ADDR1") == 0)) {
        // A REAL Cardano enterprise address: 0x61 header + blake2b-224(key). The 28-byte hash IS the
        // account payload, so a Cardano user's own address is their ZooBC account.
        std::string hrp; std::vector<uint8_t> bytes;
        if (bech32_plain_decode(a, hrp, bytes) && hrp == "addr" && bytes.size() == 29 && bytes[0] == 0x61)
            return DecodedAddress{withType(AT::ACCOUNT_TYPE_CARDANO, {bytes.begin() + 1, bytes.end()}), AT::ACCOUNT_TYPE_CARDANO, "cardano"};
        return Error{ErrorCode::ValidationError, "invalid Cardano address (expected a mainnet enterprise addr1… address)"};
    }

    // ---- Tron: base58check, 0x41 + 20-byte Keccak address ------------------------------------
    if (a[0] == 'T' && a.size() == 34) {
        auto body = b58check(a);
        if (body.size() == 21 && body[0] == 0x41)
            return DecodedAddress{withType(AT::ACCOUNT_TYPE_TRON, {body.begin()+1, body.end()}), AT::ACCOUNT_TYPE_TRON, "tron"};
        return Error{ErrorCode::ValidationError, "invalid Tron address"};
    }

    // ---- Ripple: base58check (ripple alphabet upstream), 0x00 + 20-byte HASH160 ---------------
    if (a[0] == 'r' && a.size() >= 25 && a.size() <= 35) {
        auto body = b58check(rippleToBitcoinAlphabet(a));
        if (body.size() == 21 && body[0] == 0x00)
            return DecodedAddress{withType(AT::ACCOUNT_TYPE_RIPPLE, {body.begin()+1, body.end()}), AT::ACCOUNT_TYPE_RIPPLE, "ripple"};
        return Error{ErrorCode::ValidationError, "invalid Ripple address"};
    }

    // ---- Tezos: base58check tz1 + 20-byte blake2b-160 key hash --------------------------------
    if (a.compare(0, 3, "tz1") == 0) {
        // tz1 = base58check(0x06a19f || blake2b-160(pubkey)): a 20-byte HASH, which is what the
        // Tezos verifier checks the signing key against. 35 (a 32-byte key) matched no real tz1.
        auto body = b58check(a);
        if (body.size() == 23 && body[0] == 0x06 && body[1] == 0xa1 && body[2] == 0x9f)
            return DecodedAddress{withType(AT::ACCOUNT_TYPE_TEZOS, {body.begin()+3, body.end()}), AT::ACCOUNT_TYPE_TEZOS, "tezos"};
        return Error{ErrorCode::ValidationError, "invalid Tezos address"};
    }

    // ---- Polkadot SS58: checked BEFORE bare Solana, because it carries a checksum -------------
    {
        auto ss = Ss58Decode(a);
        if (ss.ok && ss.account_id.size() == 32)
            return DecodedAddress{withType(AT::ACCOUNT_TYPE_POLKADOT, ss.account_id), AT::ACCOUNT_TYPE_POLKADOT, "polkadot"};
    }

    // ---- Solana: plain base58 of a 32-byte ed25519 key, no checksum ---------------------------
    if (a.size() >= 32 && a.size() <= 44) {
        bool ok = false; auto d = Base58Decode(a, ok);
        if (ok && d.size() == 32)
            return DecodedAddress{withType(AT::ACCOUNT_TYPE_SOLANA, d), AT::ACCOUNT_TYPE_SOLANA, "solana"};
    }

    // ---- Raw 64-hex public key → an ordinary ZooBC account -----------------------------------
    if (isHex(a, 64))
        return DecodedAddress{withType(AT::ACCOUNT_TYPE_ZBC, hexBytes(a)), AT::ACCOUNT_TYPE_ZBC, "zoobc"};

    return Error{ErrorCode::ValidationError,
                 "unrecognised address. Supported: ZooBC (ZBC_/ZBS_), Bitcoin, Ethereum, Solana, "
                 "Polkadot, Cardano, Ripple, Tron, Tezos. Use --chain to force one."};
}

// ---- src/crypto/address_decode.cpp at 2a5d1c40, lines 415-458 (verbatim) ----
std::string BridgeDestinationProblem(const std::string& chain, const std::string& destination) {
    if (destination.empty()) return "the withdrawal names no destination";
    for (char c : destination)
        if (c < 0x21 || c > 0x7e || c == '|')
            return "a destination is printable ASCII with no space and no '|'";
    std::string name;
    for (char c : chain) name.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
    if (ParseAddressChain(name) == AddressChain::Ethereum || name == "bsc") {
        const bool prefixed = destination.size() > 2 && destination[0] == '0' && (destination[1] == 'x' || destination[1] == 'X');
        const std::string digits = prefixed ? destination.substr(2) : destination;
        if (!isHex(digits, 40))
            return "an Ethereum destination is 0x and 40 hex digits (a 20-byte address)";
        // EIP-55: letters in both cases are a checksum (a letter is upper case where the matching nibble of
        // keccak256 of the lower-case hex is 8 or more); all lower or all upper case is plain hex, with none.
        bool has_lower = false, has_upper = false;
        for (char c : digits) { has_lower = has_lower || (c >= 'a' && c <= 'f'); has_upper = has_upper || (c >= 'A' && c <= 'F'); }
        if (has_lower && has_upper) {
            std::string low;
            for (char c : digits) low.push_back(static_cast<char>(std::tolower(static_cast<unsigned char>(c))));
            auto hash = Hash::Keccak256(std::vector<uint8_t>(low.begin(), low.end()));
            if (hash.IsErr() || hash.Value().size() < 20) return "the Ethereum destination's EIP-55 checksum could not be computed";
            for (size_t i = 0; i < 40; ++i) {
                const char c = digits[i];
                if (!std::isalpha(static_cast<unsigned char>(c))) continue;
                const uint8_t nibble = (i % 2 == 0) ? (hash.Value()[i / 2] >> 4) : (hash.Value()[i / 2] & 0x0f);
                if ((nibble >= 8) != (c >= 'A' && c <= 'F'))
                    return "the Ethereum destination is in mixed case, so it carries an EIP-55 checksum, and the checksum "
                           "does not match: a character is wrong";
            }
        }
        return "";
    }
    if (ParseAddressChain(name) == AddressChain::Bitcoin) {
        if (BitcoinSignature::DecodeAddressWithType(destination).IsErr())
            return "a Bitcoin destination is a Bitcoin address with a valid checksum (1..., 3..., bc1...)";
        return "";
    }
    if (ParseAddressChain(name) == AddressChain::Solana) {
        bool ok = false;
        if (Base58Decode(destination, ok).size() != 32 || !ok) return "a Solana destination is the base58 form of a 32-byte key";
        return "";
    }
    return "";
}

}  // namespace

bool TokenNameReadsAsAddress(const std::string& name) {
    return DecodeAddress(name, AddressChain::Auto).IsOk();
}

std::string WithdrawalDestinationProblem(const std::string& chain, const std::string& destination) {
    return BridgeDestinationProblem(chain, destination);
}

}  // namespace address_text_063
}  // namespace util
}  // namespace zoobc
