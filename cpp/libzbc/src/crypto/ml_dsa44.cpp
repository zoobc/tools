// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "ml_dsa44.h"

#include <openssl/core_names.h>
#include <openssl/err.h>
#include <openssl/opensslv.h>
#include <openssl/params.h>

#if OPENSSL_VERSION_NUMBER < 0x30500000L
#error "ZooBC needs OpenSSL 3.5 or newer: a node key can be ML-DSA-44, which older versions do not have. Install libssl-dev 3.5+ (Ubuntu 26.04 has it)."
#endif

namespace zoobc::crypto::ml_dsa44 {

namespace {
constexpr const char* kName = "ML-DSA-44";

struct CtxFree { void operator()(EVP_PKEY_CTX* c) const { EVP_PKEY_CTX_free(c); } };
using Ctx = std::unique_ptr<EVP_PKEY_CTX, CtxFree>;

// OpenSSL's error queue belongs to the thread and is read by other code (TLS): nothing of ours stays in it.
Error Failed(const char* what) {
    ERR_clear_error();
    return Error{ErrorCode::CryptoError, std::string("ML-DSA-44: ") + what + " failed in OpenSSL"};
}

// Fetched once for the process; the algorithm object is immutable and shared between threads.
EVP_SIGNATURE* Algorithm() {
    static EVP_SIGNATURE* const algorithm = EVP_SIGNATURE_fetch(nullptr, kName, nullptr);
    return algorithm;
}

// OpenSSL reads a parameter's bytes through a non-const pointer and never writes them.
OSSL_PARAM ContextParam(const uint8_t* context, size_t size) {
    static uint8_t none = 0;
    return OSSL_PARAM_construct_octet_string(OSSL_SIGNATURE_PARAM_CONTEXT_STRING, size ? const_cast<uint8_t*>(context) : &none, size);
}
}  // namespace

Result<Pkey> FromSeed(const uint8_t* seed, size_t size) {
    if (!seed || size != kSeedSize) return Error{ErrorCode::InvalidPrivateKey, "ML-DSA-44: a seed is 32 bytes"};
    Ctx ctx(EVP_PKEY_CTX_new_from_name(nullptr, kName, nullptr));
    if (!ctx) return Failed("key generation (is this OpenSSL older than 3.5?)");
    OSSL_PARAM params[] = {OSSL_PARAM_construct_octet_string(OSSL_PKEY_PARAM_ML_DSA_SEED, const_cast<uint8_t*>(seed), size),
                           OSSL_PARAM_construct_end()};
    EVP_PKEY* raw = nullptr;
    if (EVP_PKEY_keygen_init(ctx.get()) != 1 || EVP_PKEY_CTX_set_params(ctx.get(), params) != 1 || EVP_PKEY_generate(ctx.get(), &raw) != 1) {
        EVP_PKEY_free(raw);
        return Failed("key generation");
    }
    return Pkey(raw);
}

Result<Pkey> FromPublic(const std::vector<uint8_t>& public_key) {
    if (public_key.size() != kPublicKeySize) return Error{ErrorCode::InvalidPublicKey, "ML-DSA-44: a public key is 1312 bytes"};
    Pkey key(EVP_PKEY_new_raw_public_key_ex(nullptr, kName, nullptr, public_key.data(), public_key.size()));
    if (!key) return Failed("loading a public key");
    return key;
}

Result<Pkey> FromPrivate(const std::vector<uint8_t>& private_key) {
    if (private_key.size() != kPrivateKeySize) return Error{ErrorCode::InvalidPrivateKey, "ML-DSA-44: a private key is 2560 bytes"};
    Pkey key(EVP_PKEY_new_raw_private_key_ex(nullptr, kName, nullptr, private_key.data(), private_key.size()));
    if (!key) return Failed("loading a private key");
    return key;
}

Result<std::vector<uint8_t>> PublicOf(const EVP_PKEY* key) {
    std::vector<uint8_t> out(kPublicKeySize);
    size_t size = out.size();
    if (!key || EVP_PKEY_get_raw_public_key(key, out.data(), &size) != 1 || size != kPublicKeySize) return Failed("reading a public key");
    return out;
}

Result<std::vector<uint8_t>> Sign(EVP_PKEY* key, const uint8_t* context, size_t context_size, const std::vector<uint8_t>& message) {
    if (!key || context_size > kMaxContextSize) return Error{ErrorCode::InvalidArgument, "ML-DSA-44: no key, or a context above 255 bytes"};
    Ctx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
    int deterministic = 1;
    OSSL_PARAM params[] = {ContextParam(context, context_size),
                           OSSL_PARAM_construct_int(OSSL_SIGNATURE_PARAM_DETERMINISTIC, &deterministic), OSSL_PARAM_construct_end()};
    std::vector<uint8_t> out(kSignatureSize);
    size_t size = out.size();
    if (!ctx || !Algorithm() || EVP_PKEY_sign_message_init(ctx.get(), Algorithm(), params) != 1 ||
        EVP_PKEY_sign(ctx.get(), out.data(), &size, message.data(), message.size()) != 1 || size != kSignatureSize)
        return Failed("signing");
    return out;
}

Result<bool> Verify(EVP_PKEY* key, const uint8_t* context, size_t context_size, const std::vector<uint8_t>& message,
                    const std::vector<uint8_t>& signature) {
    if (!key || context_size > kMaxContextSize) return Error{ErrorCode::InvalidArgument, "ML-DSA-44: no key, or a context above 255 bytes"};
    if (signature.size() != kSignatureSize) return false;
    Ctx ctx(EVP_PKEY_CTX_new_from_pkey(nullptr, key, nullptr));
    OSSL_PARAM params[] = {ContextParam(context, context_size), OSSL_PARAM_construct_end()};
    if (!ctx || !Algorithm() || EVP_PKEY_verify_message_init(ctx.get(), Algorithm(), params) != 1) return Failed("preparing a verification");
    ERR_clear_error();
    const int answer = EVP_PKEY_verify(ctx.get(), signature.data(), signature.size(), message.data(), message.size());
    if (answer == 1) return true;
    // OpenSSL answers 0 for a false signature and for memory it did not get. Only the second leaves an error it marks as
    // fatal, and that one is this node's own fault: it says nothing about the signature.
    bool ours = answer < 0;
    while (const unsigned long e = ERR_get_error()) ours = ours || ERR_FATAL_ERROR(e);
    if (ours) return Failed("a verification");
    return false;
}

}  // namespace zoobc::crypto::ml_dsa44
