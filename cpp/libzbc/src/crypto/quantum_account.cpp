// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "zoobc/crypto/quantum_account.h"

#include <algorithm>
#include <cctype>
#include <string>

#include <sodium.h>

#include "zoobc/crypto/hash.h"
#include "zoobc/crypto/slip10.h"

namespace zoobc::crypto::quantum_account {

namespace {
using Bytes = std::vector<uint8_t>;
constexpr char kAddressDomain[] = "ZBC-ACCOUNT-PQ-V1";
constexpr uint8_t kEd = static_cast<uint8_t>(NodeKeyType::Ed25519);
constexpr uint8_t kMl = static_cast<uint8_t>(NodeKeyType::MlDsa44);

Error LocalFault(const std::string& what) { return Error{ErrorCode::Internal, "local fault: " + what}; }

// One half, judged by the function that judges a node's signature: the same bytes are signed and the same strict checks made.
Result<bool> HalfVerifies(uint8_t type, const Bytes& key, const Bytes& payload, Bytes signature) {
    auto k = NodePublicKey::FromParts(type, key);
    if (k.IsErr()) return LocalFault("a key of a quantum account could not be read: " + k.GetError().message);   // the length is right: only the hash can fail
    signature.insert(signature.begin(), type);
    auto good = VerifyNodeSignature(k.Value(), kDomain, payload, signature);
    if (good.IsOk()) return true;
    if (good.GetError().code == ErrorCode::InvalidSignature) return false;
    return LocalFault("a signature of a quantum account could not be judged: " + good.GetError().message);
}
}  // namespace

Result<Bytes> AddressOf(const Bytes& public_keys) {
    if (public_keys.size() != kPublicKeysSize)
        return Error{ErrorCode::InvalidPublicKey, "the public keys of a quantum account are " + std::to_string(kPublicKeysSize) +
                                                  " bytes, not " + std::to_string(public_keys.size())};
    Bytes m(kAddressDomain, kAddressDomain + sizeof kAddressDomain - 1);
    m.insert(m.end(), public_keys.begin(), public_keys.end());
    auto h = Hash::SHA3_256(m);
    if (h.IsErr()) return LocalFault("SHA3-256: " + h.GetError().message);
    if (h.Value().size() != 32) return LocalFault("SHA3-256 gave no 32 bytes");
    Bytes a{static_cast<uint8_t>(kAccountType), 0, 0, 0};
    a.insert(a.end(), h.Value().begin(), h.Value().end());
    return a;
}

std::string AddressText(const Bytes& a) {
    if (a.size() != kAddressSize || a[0] != kAccountType || a[1] != 0 || a[2] != 0 || a[3] != 0) return {};
    return ZoobcAddress::Encode(Bytes(a.begin() + 4, a.end()), kTextPrefix);
}

bool ReadsAsAddress(const std::string& text) { return ZoobcAddress::DecodeAs(text, kTextPrefix).IsOk(); }

Result<Key> Key::FromSecret(const NodeSecret& secret) {
    const auto half = [&](const char* name) -> Result<NodeSecret> {
        const std::string tag = std::string(kAddressDomain) + "/" + name;
        Bytes m(tag.begin(), tag.end());
        m.insert(m.end(), secret.Data(), secret.Data() + 32);
        auto h = Hash::SHA3_256(m);
        sodium_memzero(m.data(), m.size());
        if (h.IsErr()) return Error{h.GetError()};
        auto s = NodeSecret::FromBytes(h.Value().data(), h.Value().size());
        sodium_memzero(h.Value().data(), h.Value().size());
        return s;
    };
    auto ed = half("ed25519"), ml = half("ml-dsa-44");
    if (ed.IsErr()) return Error{ed.GetError()};
    if (ml.IsErr()) return Error{ml.GetError()};
    return Create(ed.Value(), ml.Value());
}

Result<Key> Key::FromSeed(const Bytes& bip39_seed, uint32_t account) {
    auto k = SLIP10::DeriveForPath("m/44'/883'/" + std::to_string(account) + "'/" + std::to_string(kAccountType) + "'", bip39_seed);
    if (k.IsErr()) return Error{k.GetError()};
    auto s = NodeSecret::FromBytes(k.Value().key.data(), k.Value().key.size());
    sodium_memzero(k.Value().key.data(), k.Value().key.size());
    if (s.IsErr()) return Error{s.GetError()};
    return FromSecret(s.Value());
}

Result<Key> Key::Create(const NodeSecret& ed25519, const NodeSecret& ml_dsa) {
    if (sodium_memcmp(ed25519.Data(), ml_dsa.Data(), 32) == 0)
        return Error{ErrorCode::InvalidPrivateKey, "the two halves of a quantum account need two different secrets"};
    auto ed = NodeSigningKey::Create(NodeKeyType::Ed25519, ed25519);
    if (ed.IsErr()) return Error{ed.GetError()};
    auto ml = NodeSigningKey::Create(NodeKeyType::MlDsa44, ml_dsa);
    if (ml.IsErr()) return Error{ml.GetError()};
    Bytes keys = ed.Value().PublicKey().Key();
    keys.insert(keys.end(), ml.Value().PublicKey().Key().begin(), ml.Value().PublicKey().Key().end());
    auto address = AddressOf(keys);
    if (address.IsErr()) return Error{address.GetError()};
    return Key(std::move(ed.Value()), std::move(ml.Value()), std::move(keys), std::move(address.Value()));
}

Result<Bytes> Key::Sign(const Bytes& payload) const {
    Bytes out = public_keys_;
    out.reserve(kSignatureSize);
    for (const NodeSigningKey* half : {&ed25519_, &ml_dsa_}) {
        auto s = half->Sign(kDomain, payload);
        if (s.IsErr()) return Error{s.GetError()};
        out.insert(out.end(), s.Value().begin() + 1, s.Value().end());   // without the type byte: the place says which it is
    }
    if (out.size() != kSignatureSize) return Error{ErrorCode::CryptoError, "a quantum signature of the wrong length"};
    return out;
}

Result<bool> Verify(const Bytes& payload, const Bytes& signature, const Bytes& account_address) {
    if (account_address.size() != kAddressSize || account_address[0] != kAccountType || account_address[1] != 0 ||
        account_address[2] != 0 || account_address[3] != 0)
        return Error{ErrorCode::InvalidArgument, "a quantum account address is its type (18) and 32 bytes"};
    if (signature.size() != kSignatureSize)
        return Error{ErrorCode::InvalidSignature, "the signature of a quantum account is " + std::to_string(kSignatureSize) +
                                                  " bytes, not " + std::to_string(signature.size())};
    const auto at = [&](size_t from, size_t n) { return Bytes(signature.begin() + from, signature.begin() + from + n); };
    // The keys are the sender's word until they hash to the account.
    auto address = AddressOf(at(0, kPublicKeysSize));
    if (address.IsErr()) return Error{address.GetError()};
    if (address.Value() != account_address)
        return Error{ErrorCode::InvalidSignature, "the public keys in the signature are not this quantum account's"};
    // The cheap half first. Both must hold.
    auto ed = HalfVerifies(kEd, at(0, kEd25519KeySize), payload, at(kPublicKeysSize, kEd25519SignatureSize));
    if (ed.IsErr() || !ed.Value()) return ed;
    return HalfVerifies(kMl, at(kEd25519KeySize, kMlDsaKeySize), payload, at(kPublicKeysSize + kEd25519SignatureSize, kMlDsaSignatureSize));
}

}  // namespace zoobc::crypto::quantum_account
