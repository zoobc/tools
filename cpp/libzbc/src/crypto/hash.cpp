// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "zoobc/crypto/hash.h"
#include <openssl/evp.h>
#include <cstdint>
#include <cstring>

namespace zoobc {
namespace crypto {

namespace {

// ---------------------------------------------------------------------------
// Self-contained Keccak-256 (Ethereum's pre-NIST SHA3 variant).
//
// OpenSSL 3.x does not expose the original "KECCAK-256" algorithm in its
// default provider (it provides NIST SHA3-256, which uses a different padding
// byte), so EVP_MD_fetch(..., "KECCAK-256", ...) returns null on stock builds
// and all Ethereum address/signature handling fails. Keccak-256 and SHA3-256
// share the Keccak-f[1600] permutation and differ only in the domain-suffix
// padding (0x01 for Keccak, 0x06 for SHA3-256), so we implement it directly.
//
// Lane XOR aliases the 64-bit state as bytes, which assumes a little-endian
// host; that matches the x86_64 targets this node runs on.
// ---------------------------------------------------------------------------

constexpr uint64_t kKeccakRC[24] = {
    0x0000000000000001ULL, 0x0000000000008082ULL, 0x800000000000808aULL,
    0x8000000080008000ULL, 0x000000000000808bULL, 0x0000000080000001ULL,
    0x8000000080008081ULL, 0x8000000000008009ULL, 0x000000000000008aULL,
    0x0000000000000088ULL, 0x0000000080008009ULL, 0x000000008000000aULL,
    0x000000008000808bULL, 0x800000000000008bULL, 0x8000000000008089ULL,
    0x8000000000008003ULL, 0x8000000000008002ULL, 0x8000000000000080ULL,
    0x000000000000800aULL, 0x800000008000000aULL, 0x8000000080008081ULL,
    0x8000000000008080ULL, 0x0000000080000001ULL, 0x8000000080008008ULL};

constexpr int kKeccakRotc[24] = {
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
    27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44};

constexpr int kKeccakPiln[24] = {
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
    15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1};

inline uint64_t Rotl64(uint64_t x, int n) {
    return (x << n) | (x >> (64 - n));
}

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

}  // namespace

// No bytes can make a hash fail: an error of the two functions below is this node's own (out of memory), and its code says so
// (IsLocalFault), so that nobody's transaction or block is refused for it.
Result<std::vector<uint8_t>> Hash::SHA3_256(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> hash(32);  // SHA3-256 produces 32 bytes

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        return ZOOBC_ERROR(ErrorCode::Internal, "Failed to create EVP_MD_CTX");
    }

    if (EVP_DigestInit_ex(ctx, EVP_sha3_256(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        return ZOOBC_ERROR(ErrorCode::Internal, "Failed to initialize SHA3-256 digest");
    }

    if (EVP_DigestUpdate(ctx, data.data(), data.size()) != 1) {
        EVP_MD_CTX_free(ctx);
        return ZOOBC_ERROR(ErrorCode::Internal, "Failed to update SHA3-256 digest");
    }

    unsigned int hash_len = 0;
    if (EVP_DigestFinal_ex(ctx, hash.data(), &hash_len) != 1) {
        EVP_MD_CTX_free(ctx);
        return ZOOBC_ERROR(ErrorCode::Internal, "Failed to finalize SHA3-256 digest");
    }

    EVP_MD_CTX_free(ctx);

    if (hash_len != 32) {
        return ZOOBC_ERROR(ErrorCode::Internal,
                           "Unexpected SHA3-256 hash length: " + std::to_string(hash_len));
    }

    return hash;
}

namespace {

// ---------------------------------------------------------------------------
// Self-contained RIPEMD-160 (Dobbertin, Bosselaers, Preneel, 1996).
//
// HASH160 = RIPEMD-160(SHA-256(key)) decides who owns every Bitcoin- and Ripple-typed account, so it must give
// one answer on every node. OpenSSL 3.0.0 to 3.0.6 ship RIPEMD-160 only in the legacy provider, which is not
// loaded by default: a node built against one of those refused every signature of those account types, and the
// blocks the rest of the network accepted with them. Like Keccak-256 above, the digest does not depend on how
// the host's OpenSSL was built.
// ---------------------------------------------------------------------------

constexpr uint8_t kRmdR[80] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    7, 4, 13, 1, 10, 6, 15, 3, 12, 0, 9, 5, 2, 14, 11, 8,
    3, 10, 14, 4, 9, 15, 8, 1, 2, 7, 0, 6, 13, 11, 5, 12,
    1, 9, 11, 10, 0, 8, 12, 4, 13, 3, 7, 15, 14, 5, 6, 2,
    4, 0, 5, 9, 7, 12, 2, 10, 14, 1, 3, 8, 11, 6, 15, 13};
constexpr uint8_t kRmdRp[80] = {
    5, 14, 7, 0, 9, 2, 11, 4, 13, 6, 15, 8, 1, 10, 3, 12,
    6, 11, 3, 7, 0, 13, 5, 10, 14, 15, 8, 12, 4, 9, 1, 2,
    15, 5, 1, 3, 7, 14, 6, 9, 11, 8, 12, 2, 10, 0, 4, 13,
    8, 6, 4, 1, 3, 11, 15, 0, 5, 12, 2, 13, 9, 7, 10, 14,
    12, 15, 10, 4, 1, 5, 8, 7, 6, 2, 13, 14, 0, 3, 9, 11};
constexpr uint8_t kRmdS[80] = {
    11, 14, 15, 12, 5, 8, 7, 9, 11, 13, 14, 15, 6, 7, 9, 8,
    7, 6, 8, 13, 11, 9, 7, 15, 7, 12, 15, 9, 11, 7, 13, 12,
    11, 13, 6, 7, 14, 9, 13, 15, 14, 8, 13, 6, 5, 12, 7, 5,
    11, 12, 14, 15, 14, 15, 9, 8, 9, 14, 5, 6, 8, 6, 5, 12,
    9, 15, 5, 11, 6, 8, 13, 12, 5, 12, 13, 14, 11, 8, 5, 6};
constexpr uint8_t kRmdSp[80] = {
    8, 9, 9, 11, 13, 15, 15, 5, 7, 7, 8, 11, 14, 14, 12, 6,
    9, 13, 15, 7, 12, 8, 9, 11, 7, 7, 12, 7, 6, 15, 13, 11,
    9, 7, 15, 11, 8, 6, 6, 14, 12, 13, 5, 14, 13, 13, 7, 5,
    15, 5, 8, 11, 14, 14, 6, 14, 6, 9, 12, 9, 12, 5, 15, 8,
    8, 5, 12, 9, 12, 5, 14, 6, 8, 13, 6, 5, 15, 13, 11, 11};
constexpr uint32_t kRmdK[5] = {0x00000000u, 0x5A827999u, 0x6ED9EBA1u, 0x8F1BBCDCu, 0xA953FD4Eu};
constexpr uint32_t kRmdKp[5] = {0x50A28BE6u, 0x5C4DD124u, 0x6D703EF3u, 0x7A6D76E9u, 0x00000000u};

inline uint32_t Rotl32(uint32_t x, int n) { return (x << n) | (x >> (32 - n)); }

inline uint32_t RmdF(int j, uint32_t x, uint32_t y, uint32_t z) {
    if (j < 16) return x ^ y ^ z;
    if (j < 32) return (x & y) | (~x & z);
    if (j < 48) return (x | ~y) ^ z;
    if (j < 64) return (x & z) | (y & ~z);
    return x ^ (y | ~z);
}

void Ripemd160Block(uint32_t h[5], const uint8_t* block) {
    uint32_t x[16];
    for (int i = 0; i < 16; ++i)   // little-endian words, whatever the host's byte order
        x[i] = static_cast<uint32_t>(block[4 * i]) | (static_cast<uint32_t>(block[4 * i + 1]) << 8) |
               (static_cast<uint32_t>(block[4 * i + 2]) << 16) | (static_cast<uint32_t>(block[4 * i + 3]) << 24);
    uint32_t al = h[0], bl = h[1], cl = h[2], dl = h[3], el = h[4];
    uint32_t ar = al, br = bl, cr = cl, dr = dl, er = el;
    for (int j = 0; j < 80; ++j) {
        uint32_t t = Rotl32(al + RmdF(j, bl, cl, dl) + x[kRmdR[j]] + kRmdK[j / 16], kRmdS[j]) + el;
        al = el; el = dl; dl = Rotl32(cl, 10); cl = bl; bl = t;
        t = Rotl32(ar + RmdF(79 - j, br, cr, dr) + x[kRmdRp[j]] + kRmdKp[j / 16], kRmdSp[j]) + er;
        ar = er; er = dr; dr = Rotl32(cr, 10); cr = br; br = t;
    }
    const uint32_t t = h[1] + cl + dr;
    h[1] = h[2] + dl + er;
    h[2] = h[3] + el + ar;
    h[3] = h[4] + al + br;
    h[4] = h[0] + bl + cr;
    h[0] = t;
}

std::vector<uint8_t> Ripemd160Raw(const uint8_t* data, size_t len) {
    uint32_t h[5] = {0x67452301u, 0xEFCDAB89u, 0x98BADCFEu, 0x10325476u, 0xC3D2E1F0u};
    size_t full = len / 64;
    for (size_t i = 0; i < full; ++i) Ripemd160Block(h, data + 64 * i);
    // Padding: 0x80, zeros to 56 mod 64, then the bit length as a 64-bit little-endian integer.
    uint8_t tail[128] = {0};
    const size_t rest = len - 64 * full;
    if (rest) std::memcpy(tail, data + 64 * full, rest);
    tail[rest] = 0x80;
    const size_t tail_len = rest < 56 ? 64 : 128;
    const uint64_t bits = static_cast<uint64_t>(len) * 8;
    for (int i = 0; i < 8; ++i) tail[tail_len - 8 + i] = static_cast<uint8_t>(bits >> (8 * i));
    for (size_t off = 0; off < tail_len; off += 64) Ripemd160Block(h, tail + off);
    std::vector<uint8_t> out(20);
    for (int i = 0; i < 5; ++i)
        for (int k = 0; k < 4; ++k) out[4 * i + k] = static_cast<uint8_t>(h[i] >> (8 * k));
    return out;
}

}  // namespace

Result<std::vector<uint8_t>> Hash::Keccak256(const std::vector<uint8_t>& data) {
    // Self-contained Keccak-256 (see anonymous-namespace note above): OpenSSL's
    // default provider does not expose the pre-NIST Keccak-256 that Ethereum
    // uses, so we compute it directly rather than via EVP_MD_fetch.
    return Keccak256Raw(data.data(), data.size());
}

Result<std::vector<uint8_t>> Hash::SHA256(const std::vector<uint8_t>& data) {
    std::vector<uint8_t> hash(32);  // SHA256 produces 32 bytes

    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (ctx == nullptr) {
        return ZOOBC_ERROR(ErrorCode::Internal, "Failed to create EVP_MD_CTX");
    }

    if (EVP_DigestInit_ex(ctx, EVP_sha256(), nullptr) != 1) {
        EVP_MD_CTX_free(ctx);
        return ZOOBC_ERROR(ErrorCode::Internal, "Failed to initialize SHA256 digest");
    }

    if (EVP_DigestUpdate(ctx, data.data(), data.size()) != 1) {
        EVP_MD_CTX_free(ctx);
        return ZOOBC_ERROR(ErrorCode::Internal, "Failed to update SHA256 digest");
    }

    unsigned int hash_len = 0;
    if (EVP_DigestFinal_ex(ctx, hash.data(), &hash_len) != 1) {
        EVP_MD_CTX_free(ctx);
        return ZOOBC_ERROR(ErrorCode::Internal, "Failed to finalize SHA256 digest");
    }

    EVP_MD_CTX_free(ctx);

    if (hash_len != 32) {
        return ZOOBC_ERROR(ErrorCode::Internal,
                           "Unexpected SHA256 hash length: " + std::to_string(hash_len));
    }

    return hash;
}

Result<std::vector<uint8_t>> Hash::RIPEMD160(const std::vector<uint8_t>& data) {
    // Built in (see Ripemd160Raw above): one answer on every node, whatever OpenSSL the host provides.
    return Ripemd160Raw(data.data(), data.size());
}

Result<std::vector<uint8_t>> Hash::DoubleSHA256(const std::vector<uint8_t>& data) {
    auto first_hash_result = SHA256(data);
    if (first_hash_result.IsErr()) {
        return first_hash_result;
    }

    return SHA256(first_hash_result.Value());
}

}  // namespace crypto
}  // namespace zoobc
