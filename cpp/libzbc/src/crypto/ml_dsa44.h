// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// ML-DSA-44 (FIPS 204, pure mode) over OpenSSL 3.5: the raw operations under zoobc/crypto/node_key.h. Private to the
// crypto library and to the test of NIST's vectors, whose contexts are any bytes; everyone else uses node_key.h.
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include <openssl/evp.h>

#include "zoobc/common/result.h"

namespace zoobc::crypto::ml_dsa44 {

inline constexpr size_t kSeedSize = 32;
inline constexpr size_t kPublicKeySize = 1312;
inline constexpr size_t kPrivateKeySize = 2560;
inline constexpr size_t kSignatureSize = 2420;
inline constexpr size_t kMaxContextSize = 255;

struct PkeyFree { void operator()(EVP_PKEY* k) const { EVP_PKEY_free(k); } };   // OpenSSL wipes the private part
using Pkey = std::unique_ptr<EVP_PKEY, PkeyFree>;

Result<Pkey> FromSeed(const uint8_t* seed, size_t size);
Result<Pkey> FromPublic(const std::vector<uint8_t>& public_key);
Result<Pkey> FromPrivate(const std::vector<uint8_t>& private_key);   // the expanded form, as NIST's signing vectors give it
Result<std::vector<uint8_t>> PublicOf(const EVP_PKEY* key);

// Deterministic: the 32 random bytes of FIPS 204 are zero.
Result<std::vector<uint8_t>> Sign(EVP_PKEY* key, const uint8_t* context, size_t context_size, const std::vector<uint8_t>& message);
// true / false: the signature verifies or not. An error: the library could not judge it.
Result<bool> Verify(EVP_PKEY* key, const uint8_t* context, size_t context_size, const std::vector<uint8_t>& message,
                    const std::vector<uint8_t>& signature);

}  // namespace zoobc::crypto::ml_dsa44
