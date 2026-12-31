// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "zoobc/crypto/node_key.h"

#include <algorithm>
#include <cstring>
#include <string>

#include <sodium.h>

#include "ml_dsa44.h"
#include "zoobc/crypto/hash.h"
#include "zoobc/crypto/signature.h"

namespace zoobc::crypto {

namespace {
constexpr char kKeyHashDomain[] = "ZBC-NODE-KEY-V1";

Error BadDomain() { return Error{ErrorCode::InvalidArgument, "a signing domain is 1 to 64 printable characters without a space"}; }

Result<Bytes32> HashOf(NodeKeyType type, const std::vector<uint8_t>& key) {
    std::vector<uint8_t> m(kKeyHashDomain, kKeyHashDomain + sizeof kKeyHashDomain - 1);
    m.push_back(static_cast<uint8_t>(type));
    m.insert(m.end(), key.begin(), key.end());
    auto h = Hash::SHA3_256(m);
    if (h.IsErr()) return Error{h.GetError()};
    if (h.Value().size() != 32) return Error{ErrorCode::CryptoError, "SHA3-256 gave no 32 bytes"};
    Bytes32 out;
    std::copy(h.Value().begin(), h.Value().end(), out.begin());
    return out;
}

// domain ‖ 0x00 ‖ rest: the one place the domain meets the bytes it is bound to.
std::vector<uint8_t> Bound(const SignDomain& domain, const std::vector<uint8_t>& rest) {
    std::vector<uint8_t> m;
    m.reserve(domain.Size() + 1 + rest.size());
    m.insert(m.end(), domain.Data(), domain.Data() + domain.Size());
    m.push_back(0);
    m.insert(m.end(), rest.begin(), rest.end());
    return m;
}
}  // namespace

Result<NodeKeyType> ParseNodeKeyType(uint8_t type) {
    if (type == static_cast<uint8_t>(NodeKeyType::Ed25519)) return NodeKeyType::Ed25519;
    if (type == static_cast<uint8_t>(NodeKeyType::MlDsa44)) return NodeKeyType::MlDsa44;
    return Error{ErrorCode::InvalidPublicKey, "unknown node key type " + std::to_string(type)};
}

const char* NodeKeyTypeName(NodeKeyType type) {
    switch (type) {
        case NodeKeyType::Ed25519: return "Ed25519";
        case NodeKeyType::MlDsa44: return "ML-DSA-44";
    }
    return "unknown";
}

size_t NodePublicKeySize(NodeKeyType type) {
    switch (type) {
        case NodeKeyType::Ed25519: return crypto_sign_ed25519_PUBLICKEYBYTES;
        case NodeKeyType::MlDsa44: return ml_dsa44::kPublicKeySize;
    }
    return 0;
}

size_t NodeTypedSignatureSize(NodeKeyType type) {
    switch (type) {
        case NodeKeyType::Ed25519: return 1 + crypto_sign_ed25519_BYTES;
        case NodeKeyType::MlDsa44: return 1 + ml_dsa44::kSignatureSize;
    }
    return 0;
}

bool SignDomain::Valid() const {
    return size_ >= 1 && size_ <= kMaxSize && std::all_of(Data(), Data() + size_, [](uint8_t c) { return c > 0x20 && c < 0x7F; });
}

// ---- the public key ---------------------------------------------------------------------------------------------------
Result<NodePublicKey> NodePublicKey::FromParts(uint8_t type, const std::vector<uint8_t>& key) {
    auto t = ParseNodeKeyType(type);
    if (t.IsErr()) return Error{t.GetError()};
    if (key.size() != NodePublicKeySize(t.Value()))
        return Error{ErrorCode::InvalidPublicKey, std::string("an ") + NodeKeyTypeName(t.Value()) + " node key is " +
                                                  std::to_string(NodePublicKeySize(t.Value())) + " bytes, not " + std::to_string(key.size())};
    auto h = HashOf(t.Value(), key);
    if (h.IsErr()) return Error{h.GetError()};
    return NodePublicKey(t.Value(), key, h.Value());
}

Result<NodePublicKey> NodePublicKey::FromTyped(const std::vector<uint8_t>& typed_key) {
    if (typed_key.empty()) return Error{ErrorCode::InvalidPublicKey, "an empty node key has no type"};
    return FromParts(typed_key[0], std::vector<uint8_t>(typed_key.begin() + 1, typed_key.end()));
}

std::vector<uint8_t> NodePublicKey::Typed() const {
    std::vector<uint8_t> out;
    out.reserve(1 + key_.size());
    out.push_back(static_cast<uint8_t>(type_));
    out.insert(out.end(), key_.begin(), key_.end());
    return out;
}

// ---- the secret -------------------------------------------------------------------------------------------------------
NodeSecret NodeSecret::Generate() {
    if (sodium_init() < 0) sodium_misuse();   // no random source: stop, never a guessable key
    NodeSecret s;
    randombytes_buf(s.bytes_.data(), s.bytes_.size());
    return s;
}

Result<NodeSecret> NodeSecret::FromBytes(const uint8_t* data, size_t size) {
    if (!data || size != 32) return Error{ErrorCode::InvalidPrivateKey, "a node secret is 32 bytes"};
    if (sodium_is_zero(data, size)) return Error{ErrorCode::InvalidPrivateKey, "a node secret of 32 zero bytes is an unset one"};
    NodeSecret s;
    std::memcpy(s.bytes_.data(), data, size);
    return s;
}

NodeSecret::NodeSecret(NodeSecret&& o) noexcept : bytes_(o.bytes_) { sodium_memzero(o.bytes_.data(), o.bytes_.size()); }
NodeSecret& NodeSecret::operator=(NodeSecret&& o) noexcept {
    if (this != &o) {
        bytes_ = o.bytes_;
        sodium_memzero(o.bytes_.data(), o.bytes_.size());
    }
    return *this;
}
NodeSecret::~NodeSecret() { sodium_memzero(bytes_.data(), bytes_.size()); }

// ---- the signing key --------------------------------------------------------------------------------------------------
struct NodeSigningKey::Impl {
    Impl(NodePublicKey pub) : public_key(std::move(pub)) {}
    ~Impl() {
        sodium_memzero(secret.data(), secret.size());
        sodium_memzero(ed25519.data(), ed25519.size());
    }
    NodePublicKey public_key;
    Bytes32 secret{};
    std::array<uint8_t, crypto_sign_ed25519_SECRETKEYBYTES> ed25519{};   // type 1
    ml_dsa44::Pkey ml_dsa;                                               // type 2
};

NodeSigningKey::NodeSigningKey(std::unique_ptr<Impl> impl) : impl_(std::move(impl)) {}
NodeSigningKey::NodeSigningKey(NodeSigningKey&&) noexcept = default;
NodeSigningKey& NodeSigningKey::operator=(NodeSigningKey&&) noexcept = default;
NodeSigningKey::~NodeSigningKey() = default;

Result<NodeSigningKey> NodeSigningKey::Create(NodeKeyType type, const NodeSecret& secret) {
    if (sodium_init() < 0) return Error{ErrorCode::CryptoError, "libsodium did not start"};
    if (sodium_is_zero(secret.Data(), 32)) return Error{ErrorCode::InvalidPrivateKey, "the node secret is empty (it was moved away)"};
    const uint8_t type_byte = static_cast<uint8_t>(type);
    std::unique_ptr<Impl> impl;
    switch (type) {
        case NodeKeyType::Ed25519: {
            std::vector<uint8_t> pub(crypto_sign_ed25519_PUBLICKEYBYTES);
            std::array<uint8_t, crypto_sign_ed25519_SECRETKEYBYTES> sk{};
            if (crypto_sign_ed25519_seed_keypair(pub.data(), sk.data(), secret.Data()) != 0)
                return Error{ErrorCode::CryptoError, "Ed25519 key generation failed"};
            auto key = NodePublicKey::FromParts(type_byte, pub);
            if (key.IsOk()) {
                impl = std::make_unique<Impl>(key.Value());
                impl->ed25519 = sk;
            }
            sodium_memzero(sk.data(), sk.size());
            if (key.IsErr()) return Error{key.GetError()};
            break;
        }
        case NodeKeyType::MlDsa44: {
            auto pkey = ml_dsa44::FromSeed(secret.Data(), 32);
            if (pkey.IsErr()) return Error{pkey.GetError()};
            auto pub = ml_dsa44::PublicOf(pkey.Value().get());
            if (pub.IsErr()) return Error{pub.GetError()};
            auto key = NodePublicKey::FromParts(type_byte, pub.Value());
            if (key.IsErr()) return Error{key.GetError()};
            impl = std::make_unique<Impl>(key.Value());
            impl->ml_dsa = std::move(pkey.Value());
            break;
        }
    }
    if (!impl) return Error{ErrorCode::InvalidPrivateKey, "unknown node key type " + std::to_string(type_byte)};
    std::memcpy(impl->secret.data(), secret.Data(), 32);
    return NodeSigningKey(std::move(impl));
}

const NodePublicKey& NodeSigningKey::PublicKey() const { return impl_->public_key; }

Result<std::vector<uint8_t>> NodeSigningKey::Sign(const SignDomain& domain, const std::vector<uint8_t>& message) const {
    if (!impl_) return Error{ErrorCode::InvalidPrivateKey, "this signing key was moved away"};
    if (!domain.Valid()) return BadDomain();
    const NodeKeyType type = impl_->public_key.Type();
    std::vector<uint8_t> raw;
    switch (type) {
        case NodeKeyType::Ed25519: {
            const auto m = Bound(domain, message);
            raw.resize(crypto_sign_ed25519_BYTES);
            if (crypto_sign_ed25519_detached(raw.data(), nullptr, m.data(), m.size(), impl_->ed25519.data()) != 0)
                return Error{ErrorCode::CryptoError, "Ed25519 signing failed"};
            break;
        }
        case NodeKeyType::MlDsa44: {
            auto s = ml_dsa44::Sign(impl_->ml_dsa.get(), domain.Data(), domain.Size(), message);
            if (s.IsErr()) return s;
            raw = std::move(s.Value());
            break;
        }
    }
    std::vector<uint8_t> out;
    out.reserve(1 + raw.size());
    out.push_back(static_cast<uint8_t>(type));
    out.insert(out.end(), raw.begin(), raw.end());
    return out;
}

Result<Bytes32> NodeSigningKey::DeriveSecret(const SignDomain& domain, const std::vector<uint8_t>& context) const {
    if (!impl_) return Error{ErrorCode::InvalidPrivateKey, "this signing key was moved away"};
    if (!domain.Valid()) return BadDomain();
    std::vector<uint8_t> rest;
    rest.reserve(64 + context.size());   // reserved whole: a growing vector would leave copies of the secret behind
    rest.insert(rest.end(), impl_->secret.begin(), impl_->secret.end());
    rest.insert(rest.end(), impl_->public_key.Hash().begin(), impl_->public_key.Hash().end());
    rest.insert(rest.end(), context.begin(), context.end());
    auto m = Bound(domain, rest);
    auto h = Hash::SHA3_256(m);
    sodium_memzero(rest.data(), rest.size());
    sodium_memzero(m.data(), m.size());
    if (h.IsErr()) return Error{h.GetError()};
    if (h.Value().size() != 32) return Error{ErrorCode::CryptoError, "SHA3-256 gave no 32 bytes"};
    Bytes32 out;
    std::copy(h.Value().begin(), h.Value().end(), out.begin());
    sodium_memzero(h.Value().data(), h.Value().size());
    return out;
}

// ---- verification -----------------------------------------------------------------------------------------------------
Result<void> VerifyNodeSignature(const NodePublicKey& key, const SignDomain& domain, const std::vector<uint8_t>& message,
                                 const std::vector<uint8_t>& typed_signature) {
    if (!domain.Valid()) return BadDomain();
    if (typed_signature.empty()) return Error{ErrorCode::InvalidSignature, "an empty node signature"};
    if (typed_signature[0] != static_cast<uint8_t>(key.Type()))
        return Error{ErrorCode::InvalidSignature, "a signature of type " + std::to_string(typed_signature[0]) + " for an " +
                                                  NodeKeyTypeName(key.Type()) + " node key"};
    if (typed_signature.size() != NodeTypedSignatureSize(key.Type()))
        return Error{ErrorCode::InvalidSignature, std::string("an ") + NodeKeyTypeName(key.Type()) + " node signature is " +
                                                  std::to_string(NodeTypedSignatureSize(key.Type())) + " bytes with its type, not " +
                                                  std::to_string(typed_signature.size())};
    const std::vector<uint8_t> raw(typed_signature.begin() + 1, typed_signature.end());
    Result<bool> good = false;
    switch (key.Type()) {
        case NodeKeyType::Ed25519:
            if (sodium_init() < 0) return Error{ErrorCode::CryptoError, "libsodium did not start"};
            good = Signature::Verify(Bound(domain, message), raw, key.Key());
            break;
        case NodeKeyType::MlDsa44: {
            auto pkey = ml_dsa44::FromPublic(key.Key());
            if (pkey.IsErr()) return Error{pkey.GetError()};
            good = ml_dsa44::Verify(pkey.Value().get(), domain.Data(), domain.Size(), message, raw);
            break;
        }
    }
    if (good.IsErr()) return Error{good.GetError()};
    if (!good.Value()) return Error{ErrorCode::InvalidSignature, std::string("the ") + NodeKeyTypeName(key.Type()) + " node signature does not verify"};
    return Result<void>();
}

}  // namespace zoobc::crypto
