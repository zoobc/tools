// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// An sr25519 (schnorrkel) key from a 32-byte mini-secret, expanded the way substrate's Pair::from_seed, Polkadot.js's
// sr25519PairFromSeed and the ZooBC wallet (a Polkadot account from a 64-hex key) expand it, schnorrkel's
// ExpansionMode::Ed25519: SHA-512 of the mini-secret; its first 32 bytes, clamped as an Ed25519 scalar and divided by
// the cofactor 8, are the secret scalar, its last 32 the signing nonce; the public key is the scalar times the
// Ristretto base point. The node verifies a Polkadot account (type 12) against that key (src/crypto/sr25519.cpp), so
// this is the account zbc-account-gen prints for Polkadot. Checked against @polkadot/util-crypto's vector
// (tests/vectors/polkadot_sr25519.md: the seed 0x42 x 32 gives a4d007a9...) by GenesisAddressFormats.
// libsodium's Ristretto255 only: nothing vendored.
#include <cstdint>
#include <vector>
#include <sodium.h>

namespace zbctool {

struct Sr25519Key {
    std::vector<uint8_t> scalar;       // 32 bytes, little-endian (below 2^253, not reduced)
    std::vector<uint8_t> nonce;        // 32 bytes
    std::vector<uint8_t> public_key;   // 32 bytes, a Ristretto255 encoding: the Polkadot AccountId
};

inline bool Sr25519FromMiniSecret(const std::vector<uint8_t>& mini, Sr25519Key& out) {
    if (mini.size() != 32) return false;
    uint8_t h[64], k[32];
    crypto_hash_sha512(h, mini.data(), mini.size());
    for (int i = 0; i < 32; ++i) k[i] = h[i];
    k[0] &= 248; k[31] &= 63; k[31] |= 64;
    std::vector<uint8_t> s(32), pub(32);
    for (int i = 0; i < 31; ++i) s[i] = static_cast<uint8_t>((k[i] >> 3) | (k[i + 1] << 5));
    s[31] = static_cast<uint8_t>(k[31] >> 3);
    const bool ok = crypto_scalarmult_ristretto255_base(pub.data(), s.data()) == 0;
    if (ok) {
        out.scalar = s;
        out.nonce.assign(h + 32, h + 64);
        out.public_key = pub;
    }
    sodium_memzero(h, sizeof h);
    sodium_memzero(k, sizeof k);
    sodium_memzero(s.data(), s.size());
    return ok;
}

}  // namespace zbctool
