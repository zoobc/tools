// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Node keys (release 0.7.2, design section 1): a node's key has a TYPE, and nothing here has a default type.
//
//   type 1  Ed25519     public key    32 bytes, signature    64 bytes
//   type 2  ML-DSA-44   public key 1,312 bytes, signature 2,420 bytes (FIPS 204, pure mode)
//
// Exact bytes:
//   typed key        type(1) ‖ key
//   key hash         SHA3-256( "ZBC-NODE-KEY-V1" ‖ type(1) ‖ key )                              32 bytes, both types
//   typed signature  type(1) ‖ signature                                                    65 or 2,421 bytes
//   Ed25519 signs    domain ‖ 0x00 ‖ message        (the form "ZBC-P2P-RPC-V3" ‖ 0 ‖ ... has today)
//   ML-DSA-44 signs  message, with the domain as the FIPS 204 context string, deterministically (rnd = 32 zero bytes)
// A domain is 1 to 64 printable ASCII characters without a space, so it never holds the 0x00 that ends it: two
// different (domain, message) pairs never give the same signed bytes.
//
// Verification takes the key object, never a type from the message: a signature whose type is not the key's is refused
// before any arithmetic. Ed25519 is checked by crypto::Signature::Verify, the strict check the tree has always used
// (libsodium: canonical S, canonical public key, no point of small order).
//
// A verifier cannot tell a deterministic ML-DSA signature from a randomised one, and a signer can make many valid ones:
// no rule may draw randomness from a signature, or from a hash that covers one.
#include <array>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <vector>

#include "zoobc/common/result.h"

namespace zoobc::crypto {

using Bytes32 = std::array<uint8_t, 32>;

enum class NodeKeyType : uint8_t { Ed25519 = 1, MlDsa44 = 2 };   // no zero value: an unset type is not a type

// The type a byte names; any other byte is an error.
Result<NodeKeyType> ParseNodeKeyType(uint8_t type);
const char* NodeKeyTypeName(NodeKeyType type);
size_t NodePublicKeySize(NodeKeyType type);        // 32 or 1,312
size_t NodeTypedSignatureSize(NodeKeyType type);   // 65 or 2,421: the type byte included

// What a signature is for. Made from a string literal only, so a domain never comes from a message.
class SignDomain {
public:
    static constexpr size_t kMaxSize = 64;
    template <size_t N>
    constexpr explicit SignDomain(const char (&literal)[N]) : text_(literal), size_(N - 1) {
        static_assert(N > 1 && N - 1 <= kMaxSize, "a signing domain has 1 to 64 characters");
    }
    const uint8_t* Data() const { return reinterpret_cast<const uint8_t*>(text_); }
    size_t Size() const { return size_; }
    bool Valid() const;   // printable ASCII, no space; signing and verifying refuse any other

private:
    const char* text_;
    size_t size_;
};

// A public key with its type and its hash. It exists only in a valid form: known type, that type's exact length.
class NodePublicKey {
public:
    static Result<NodePublicKey> FromParts(uint8_t type, const std::vector<uint8_t>& key);
    static Result<NodePublicKey> FromTyped(const std::vector<uint8_t>& typed_key);   // type(1) ‖ key

    NodeKeyType Type() const { return type_; }
    const std::vector<uint8_t>& Key() const { return key_; }   // without the type byte
    std::vector<uint8_t> Typed() const;
    const Bytes32& Hash() const { return hash_; }              // the node's identity
    bool operator==(const NodePublicKey& o) const { return type_ == o.type_ && key_ == o.key_; }
    bool operator!=(const NodePublicKey& o) const { return !(*this == o); }

private:
    NodePublicKey(NodeKeyType type, std::vector<uint8_t> key, const Bytes32& hash) : type_(type), key_(std::move(key)), hash_(hash) {}
    NodeKeyType type_;
    std::vector<uint8_t> key_;
    Bytes32 hash_;
};

// The 32 secret bytes of a node, for either type. Moves, never copies, and wipes itself. There is no text form.
class NodeSecret {
public:
    static NodeSecret Generate();                                          // from the system's random source
    static Result<NodeSecret> FromBytes(const uint8_t* data, size_t size);   // exactly 32 bytes, not all zero
    NodeSecret(NodeSecret&& o) noexcept;
    NodeSecret& operator=(NodeSecret&& o) noexcept;
    NodeSecret(const NodeSecret&) = delete;
    NodeSecret& operator=(const NodeSecret&) = delete;
    ~NodeSecret();
    const uint8_t* Data() const { return bytes_.data(); }   // for writing the key file; never log it

private:
    NodeSecret() : bytes_{} {}
    Bytes32 bytes_;
};

// A node's signing key. Both types are generated from the 32-byte secret (Ed25519: RFC 8032's seed; ML-DSA-44: the
// seed xi of FIPS 204 key generation). Signing may run on several threads at once.
class NodeSigningKey {
public:
    static Result<NodeSigningKey> Create(NodeKeyType type, const NodeSecret& secret);
    NodeSigningKey(NodeSigningKey&&) noexcept;
    NodeSigningKey& operator=(NodeSigningKey&&) noexcept;
    ~NodeSigningKey();

    const NodePublicKey& PublicKey() const;
    // The typed signature.
    Result<std::vector<uint8_t>> Sign(const SignDomain& domain, const std::vector<uint8_t>& message) const;
    // Another secret of this node: SHA3-256( domain ‖ 0x00 ‖ secret(32) ‖ key hash(32) ‖ context ). The key hash makes
    // it differ between the two types of one secret.
    Result<Bytes32> DeriveSecret(const SignDomain& domain, const std::vector<uint8_t>& context) const;

private:
    struct Impl;
    explicit NodeSigningKey(std::unique_ptr<Impl> impl);
    std::unique_ptr<Impl> impl_;
};

// Ok when `typed_signature` is `key`'s signature of `message` under `domain`. Everything else is an error, so there is
// no value to forget to read:
//   InvalidSignature  the signature is refused: wrong type, wrong length, or it does not verify
//   any other code    THIS node could not judge it (the crypto library failed, a bad domain): never a verdict on the
//                     signer, and never a reason to call a block invalid
Result<void> VerifyNodeSignature(const NodePublicKey& key, const SignDomain& domain, const std::vector<uint8_t>& message,
                                 const std::vector<uint8_t>& typed_signature);

// A node's id: the first 8 bytes of the key hash it registered with, little-endian, the top bit cleared. It stays the
// node's when its key changes. 0 for anything shorter than 8 bytes.
inline int64_t NodeIdOfKeyHash(const std::vector<uint8_t>& key_hash) {
    if (key_hash.size() < 8) return 0;
    uint64_t id = 0;
    for (int i = 7; i >= 0; --i) id = id << 8 | key_hash[static_cast<size_t>(i)];
    return static_cast<int64_t>(id & 0x7FFFFFFFFFFFFFFFULL);
}

}  // namespace zoobc::crypto
