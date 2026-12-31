// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// CONSENSUS. FROZEN. Only rule token_name_not_tron_ss58_address (TransactionUtil::HasValidTokenNameShape) may call this file.
//
// Rule token_name_not_address refuses an IssueToken name that release 0.6.3's address parser reads as an address
// (util/address_text_063.h). That parser refused a text beginning like a Bitcoin bech32, Cardano or Tezos address at that
// form, so a Tron address beginning "TB1" (about 1 in 1,500) and an SS58 address of network prefix 1, 4, 5 or 8 beginning
// "bc1", "tb1", "TB1", "addr1", "tz1", ... never reached the Tron and SS58 readers, and such a name was allowed while
// every other Tron or SS58 address was refused. In 0.7.0 the decoder of the API and the tools reads them (ADR70), so a
// wallet reads such a name as an address. Rule token_name_not_tron_ss58_address (bundle 700) refuses them too, with this
// reading: the two readers of 0.6.3 that the early refusals hid, each copied from util/address_text_063.cpp (itself
// release 0.6.3's source, line for line), standing alone. No other form needs it: Bitcoin base58 begins 1 or 3, Ripple r,
// a Solana key and 64 hex carry no checksum and stay as 0.6.3 reads them (docs/ADDRESS_FORMAT.md, "Which form a text is").
// Standard primitives from outside: SHA-256 (OpenSSL EVP) and BLAKE2b-512 (libsodium). Test TokenNameTronSs58Address pins
// them with known answers.
//
// Never edit it. A change to which text the rule refuses is a consensus change: a release that wants one adds a rule.
#include "zoobc/util/address_text_070.h"

#include <cstdint>
#include <string>
#include <vector>

#include <openssl/evp.h>
#include <sodium.h>

namespace zoobc {
namespace util {
namespace address_text_070 {
namespace {

const char* B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

// address_text_063.cpp base58Decode (src/crypto/ss58.cpp at 2a5d1c40, lines 25-40)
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

// SHA-256 by OpenSSL EVP, as address_text_063.cpp Hash::SHA256; false when OpenSSL fails (then nothing reads).
bool sha256(const std::vector<uint8_t>& in, std::vector<uint8_t>& out) {
    out.assign(32, 0);
    unsigned int len = 0;
    return EVP_Digest(in.data(), in.size(), out.data(), &len, EVP_sha256(), nullptr) == 1 && len == 32;
}

// address_text_063.cpp b58check (src/crypto/address_decode.cpp at 2a5d1c40, lines 46-60): the payload without its
// 4-byte double-SHA-256 checksum, or empty.
std::vector<uint8_t> b58check(const std::string& s) {
    std::vector<uint8_t> raw;
    if (!base58Decode(s, raw) || raw.size() < 5) return {};
    std::vector<uint8_t> body(raw.begin(), raw.end() - 4), h1, h2;
    if (!sha256(body, h1) || !sha256(h1, h2)) return {};
    for (size_t i = 0; i < 4; i++)
        if (h2[i] != raw[raw.size() - 4 + i]) return {};
    return body;
}

// address_text_063.cpp DetectAddress, its Tron step (src/crypto/address_decode.cpp at 2a5d1c40): 'T', 34 characters,
// base58check of 21 bytes beginning 0x41.
bool tron(const std::string& a) {
    if (a.size() != 34 || a[0] != 'T') return false;
    const std::vector<uint8_t> body = b58check(a);
    return body.size() == 21 && body[0] == 0x41;
}

// address_text_063.cpp Ss58Decode (src/crypto/ss58.cpp at 2a5d1c40, lines 42-56 and 80-94), and DetectAddress's
// Polkadot step (a 32-byte account): base58 of 35 bytes, a one-byte prefix (bit 0x40 clear), the checksum.
bool ss58(const std::string& a) {
    std::vector<uint8_t> raw;
    if (!base58Decode(a, raw)) return false;
    if (raw.size() != 1 + 32 + 2) return false;
    if (raw[0] & 0x40) return false;
    static const uint8_t PRE[7] = {'S', 'S', '5', '8', 'P', 'R', 'E'};
    std::vector<uint8_t> buf(PRE, PRE + 7);
    buf.insert(buf.end(), raw.begin(), raw.begin() + 1 + 32);
    std::vector<uint8_t> h(64);
    crypto_generichash_blake2b(h.data(), h.size(), buf.data(), buf.size(), nullptr, 0);
    return raw[33] == h[0] && raw[34] == h[1];
}

}  // namespace

bool TronOrSs58Address(const std::string& name) { return tron(name) || ss58(name); }

}  // namespace address_text_070
}  // namespace util
}  // namespace zoobc
