// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "zoobc/crypto/node_key_text.h"

#include <algorithm>
#include <optional>

#include <sodium.h>

#include "zoobc/crypto/address_decode.h"
#include "zoobc/crypto/hash.h"
#include "zoobc/crypto/slip10.h"

namespace zoobc::crypto {

namespace {
using Bytes = std::vector<uint8_t>;

// Bytes that are wiped when they go.
struct Wiped {
    Bytes b;
    ~Wiped() { if (!b.empty()) sodium_memzero(b.data(), b.size()); }
};

bool Unhex(const std::string& s, size_t from, Bytes& out) {
    auto digit = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
    if (from >= s.size() || (s.size() - from) % 2) return false;
    out.reserve((s.size() - from) / 2);
    for (size_t i = from; i < s.size(); i += 2) {
        const int hi = digit(s[i]), lo = digit(s[i + 1]);
        if (hi < 0 || lo < 0) return false;
        out.push_back(static_cast<uint8_t>(hi << 4 | lo));
    }
    return true;
}

std::string Hex(const uint8_t* data, size_t size) {
    static const char* d = "0123456789abcdef";
    std::string s;
    s.reserve(size * 2);
    for (size_t i = 0; i < size; ++i) { s += d[data[i] >> 4]; s += d[data[i] & 15]; }
    return s;
}

Error Bad(const std::string& why) { return Error{ErrorCode::InvalidArgument, why}; }

Result<NodeSigningKey> KeyOf(NodeKeyType type, const uint8_t* secret) {
    auto s = NodeSecret::FromBytes(secret, 32);
    if (s.IsErr()) return Error{s.GetError()};
    return NodeSigningKey::Create(type, s.Value());
}

constexpr const char* kNoType =
    "does not say its type. A key made before 0.7.2 is an Ed25519 key: write ed25519: in front of its 64 digits. "
    "The two forms are ed25519:<64 hex digits> and ml-dsa-44:<64 hex digits>";
}  // namespace

const char* NodeKeyTypeWord(NodeKeyType type) {
    switch (type) {
        case NodeKeyType::Ed25519: return "ed25519";
        case NodeKeyType::MlDsa44: return "ml-dsa-44";
    }
    return "unknown";
}

Result<NodeKeyType> ParseNodeKeyTypeWord(const std::string& word) {
    for (auto t : {NodeKeyType::Ed25519, NodeKeyType::MlDsa44}) if (word == NodeKeyTypeWord(t)) return t;
    return Bad("a node key's type is ed25519 or ml-dsa-44");
}

std::string NodeKeyText(NodeKeyType type, const NodeSecret& secret) {
    return std::string(NodeKeyTypeWord(type)) + ":" + Hex(secret.Data(), 32);
}

Result<NodeSigningKey> NodeKeyFromText(const std::string& text) {
    const auto colon = text.find(':');
    if (colon == std::string::npos) return Bad(std::string("the node key ") + kNoType);
    auto type = ParseNodeKeyTypeWord(text.substr(0, colon));
    if (type.IsErr()) return Error{type.GetError()};
    Wiped secret;
    if (!Unhex(text, colon + 1, secret.b) || secret.b.size() != 32)
        return Bad(std::string("the node key is not 64 hex digits after ") + NodeKeyTypeWord(type.Value()) + ":");
    return KeyOf(type.Value(), secret.b.data());
}

Result<NodeSigningKey> NodeKeyFromConfig(const std::string& private_text, const std::string& public_text) {
    // The public line's 32 bytes (a ZNK_ address, or 64 digits), or its typed key.
    std::optional<Bytes> named, typed;
    if (!public_text.empty()) {
        Bytes b;
        if (ZoobcAddress::IsFormatted(public_text, "ZNK")) {
            auto d = ZoobcAddress::Decode(public_text);
            if (d.IsErr()) return Bad("node_public_key is not a valid ZNK_ address: " + d.GetError().message);
            named = d.Value();
        } else if (!Unhex(public_text, 0, b)) return Bad("node_public_key is neither a ZNK_ address nor hex digits");
        else if (b.size() == 32) named = b;
        else {
            auto k = NodePublicKey::FromTyped(b);
            if (k.IsErr()) return Bad("node_public_key is not a node's public key: " + k.GetError().message);
            typed = b;
        }
    }
    auto is_its_own = [&](const NodePublicKey& k) {   // the name or the typed key of `k`
        if (typed) return *typed == k.Typed();
        return named && std::equal(named->begin(), named->end(), k.Hash().begin(), k.Hash().end());
    };
    const Error other = Bad("node_public_key does not match node_private_key. Remove node_public_key (it is worked out from the key) or correct it");

    if (private_text.find(':') != std::string::npos) {
        auto key = NodeKeyFromText(private_text);
        if (key.IsErr()) return Error{key.GetError()};
        const auto& pub = key.Value().PublicKey();
        // The old public line beside a key that now states its type: an operator who only wrote the word in front of the digits.
        const bool raw_ed = pub.Type() == NodeKeyType::Ed25519 && named && *named == pub.Key();
        if (!public_text.empty() && !is_its_own(pub) && !raw_ed) return other;
        return key;
    }

    Wiped bare;
    if (!Unhex(private_text, 0, bare.b) || (bare.b.size() != 32 && bare.b.size() != 64)) return Bad(std::string("node_private_key ") + kNoType);
    auto key = KeyOf(NodeKeyType::Ed25519, bare.b.data());
    if (key.IsErr()) return Error{key.GetError()};
    const auto& pub = key.Value().PublicKey();
    const bool raw_ed = named && *named == pub.Key();
    if (bare.b.size() == 64) {
        if (!std::equal(pub.Key().begin(), pub.Key().end(), bare.b.begin() + 32)) return Bad("node_private_key: its second half is not the Ed25519 public key of its first");
        if (!public_text.empty() && !raw_ed && !is_its_own(pub)) return other;
        return key;
    }
    if (raw_ed || is_its_own(pub)) return key;   // the public line says Ed25519
    if (!public_text.empty()) return Bad("node_private_key does not say its type, and node_public_key is not the Ed25519 public key of it: write the type in front of "
                                         "the digits (ed25519: or ml-dsa-44:), and correct node_public_key or remove it");
    return Bad(std::string("node_private_key ") + kNoType);
}

std::string NodeKeyName(const NodePublicKey& key) { return ZoobcAddress::Encode(Bytes(key.Hash().begin(), key.Hash().end()), "ZNK"); }
std::string NodeKeyPublicText(const NodePublicKey& key) { const Bytes t = key.Typed(); return Hex(t.data(), t.size()); }

namespace {
constexpr const char* kProofWord = "ZBCNODE1:";
Result<Bytes> Check4(const Bytes& b) {
    auto h = Hash::SHA3_256(b);
    if (h.IsErr()) return Error{h.GetError()};
    return Bytes(h.Value().begin(), h.Value().begin() + 4);
}
}  // namespace

Result<std::string> WriteNodeProofText(const NodePublicKey& key, const Bytes& proof) {
    Bytes b = key.Typed();
    b.insert(b.end(), proof.begin(), proof.end());
    auto check = Check4(b);
    if (check.IsErr()) return Error{check.GetError()};
    b.insert(b.end(), check.Value().begin(), check.Value().end());
    std::string out(sodium_base64_encoded_len(b.size(), sodium_base64_VARIANT_ORIGINAL), '\0');
    sodium_bin2base64(out.data(), out.size(), b.data(), b.size(), sodium_base64_VARIANT_ORIGINAL);
    out.pop_back();   // its closing zero
    return kProofWord + out;
}

Result<NodeProofText> ReadNodeProofText(const std::string& text) {
    const std::string word = kProofWord;
    if (text.compare(0, word.size(), word) != 0) return Bad("this is not a node's proof: it begins with " + word);
    const std::string body = text.substr(word.size());
    Bytes b(body.size());
    size_t size = 0;
    const char* end = nullptr;
    if (sodium_base642bin(b.data(), b.size(), body.data(), body.size(), nullptr, &size, &end, sodium_base64_VARIANT_ORIGINAL) != 0 ||
        end != body.data() + body.size())
        return Bad("the node's proof is damaged: copy the whole line again");
    b.resize(size);
    if (b.size() < 5) return Bad("the node's proof is damaged: copy the whole line again");
    const Bytes given(b.end() - 4, b.end());
    b.resize(b.size() - 4);
    auto check = Check4(b);
    if (check.IsErr()) return Error{check.GetError()};
    if (check.Value() != given) return Bad("the node's proof is damaged: copy the whole line again");
    const auto type = static_cast<NodeKeyType>(b[0]);
    if (type != NodeKeyType::Ed25519 && type != NodeKeyType::MlDsa44) return Bad("the node's proof names a key type this program does not know");
    const size_t key_size = 1 + NodePublicKeySize(type), sig_size = NodeTypedSignatureSize(type);
    if (b.size() <= key_size + sig_size) return Bad("the node's proof is too short for its key type");
    auto key = NodePublicKey::FromTyped(Bytes(b.begin(), b.begin() + static_cast<std::ptrdiff_t>(key_size)));
    if (key.IsErr()) return Error{key.GetError()};
    return NodeProofText{key.Value(), Bytes(b.begin() + static_cast<std::ptrdiff_t>(key_size), b.end() - static_cast<std::ptrdiff_t>(sig_size)),
                         Bytes(b.end() - static_cast<std::ptrdiff_t>(sig_size), b.end())};
}

Result<Bytes> AccountOfAddressText(const std::string& address) {
    auto a = DecodeAccountAddress(address);
    if (a.IsErr()) return Error{a.GetError()};
    return a.Value().address;
}

}  // namespace zoobc::crypto
