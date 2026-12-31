// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Rule registry_key_proof_of_possession. RegisterGateway and RegisterRelay name a key the registrant claims to hold (the
// gateway's or the relay's own Ed25519 key); without a proof any account registered another operator's key with its own
// domain and url, and the real gateway's heartbeats (signed by the key, from any sender) then kept the squatter's row
// alive. Under the rule the body ends with a 64-byte Ed25519 signature by that key over
//   tag || genesis hash (32) || the sender's canonical account || the body before the signature,
// tag "ZBC-REGISTER-GATEWAY" or "ZBC-REGISTER-RELAY": the chain, the owner, the key (the body's first 32 bytes), the
// gateway a relay binds to, the domain and the url, all bound. The rest of the body is unchanged.
#include <cstdint>
#include <string>
#include <vector>

#include "zoobc/common/chain_identity.h"
#include "zoobc/common/types.h"
#include "zoobc/crypto/signature.h"
#include "zoobc/transaction/account_state.h"

namespace zoobc {
namespace transaction {
namespace registry_key_proof {

constexpr size_t kSignatureBytes = 64;

inline const char* TagFor(TransactionType type) {
    return type == TransactionType::RegisterRelay ? "ZBC-REGISTER-RELAY" : "ZBC-REGISTER-GATEWAY";
}

// The bytes the registered key signs, for a body without its signature.
inline std::vector<uint8_t> Message(TransactionType type, const std::vector<uint8_t>& sender, const std::vector<uint8_t>& unsigned_body) {
    const std::string tag = TagFor(type);
    std::vector<uint8_t> m(tag.begin(), tag.end());
    const auto& genesis = chain::Identity::GenesisHash();
    m.insert(m.end(), genesis.begin(), genesis.end());
    const auto owner = AccountState::CanonicalAccountKey(sender);
    m.insert(m.end(), owner.begin(), owner.end());
    m.insert(m.end(), unsigned_body.begin(), unsigned_body.end());
    return m;
}

// Checks the proof of a RegisterGateway / RegisterRelay body; on success *unsigned_body is the body without the
// signature (the layout every reader parses). Returns the refusal text, "" when the key signed it.
inline std::string Check(TransactionType type, const std::vector<uint8_t>& sender, const std::vector<uint8_t>& body,
                         std::vector<uint8_t>* unsigned_body) {
    if (body.size() < 32 + kSignatureBytes) return "the body must end with the registered key's 64-byte signature";
    std::vector<uint8_t> rest(body.begin(), body.end() - kSignatureBytes);
    const std::vector<uint8_t> signature(body.end() - kSignatureBytes, body.end());
    const std::vector<uint8_t> key(rest.begin(), rest.begin() + 32);
    auto ok = crypto::Signature::Verify(Message(type, sender, rest), signature, key);
    if (ok.IsErr() || !ok.Value())
        return "the registered key did not sign this registration (a proof that the registrant holds the key is required)";
    if (unsigned_body) *unsigned_body = std::move(rest);
    return std::string();
}

// The fields of a registry body. RegisterGateway and RegisterArchival: the registered key (32) | domain_len (u32 LE) |
// domain | url_len (u32 LE) | url; RegisterRelay: the relay key (32) | the gateway key (32) | the same. Under the rule a
// RegisterGateway or RegisterRelay body ends with the registered key's signature after them. One reader for the
// structural check, the executor and admission's public-address check, so none of them reads the signature as the url.
struct Fields {
    std::vector<uint8_t> key, gateway_key;
    std::string domain, url;
};

inline bool CarriesProof(TransactionType type) {
    return type == TransactionType::RegisterGateway || type == TransactionType::RegisterRelay;
}

// The bytes the fields are read from: the body without its trailing signature when the rule is in force for this type.
inline std::vector<uint8_t> FieldBytes(TransactionType type, const std::vector<uint8_t>& body, bool rule_on) {
    if (!rule_on || !CarriesProof(type) || body.size() < kSignatureBytes) return body;
    return std::vector<uint8_t>(body.begin(), body.end() - kSignatureBytes);
}

// Reads the fields from `b` (a body without its signature). Returns "" or the shape problem. `bounded` holds the lengths
// to what the structural check allows (a domain of 1 to 256 bytes, a url of 1 to 1,024); the executor, which runs after
// that check, reads without the upper bounds, as it always did.
inline std::string ParseFields(TransactionType type, const std::vector<uint8_t>& b, Fields& out, bool bounded = true) {
    const size_t keys = type == TransactionType::RegisterRelay ? 64 : 32;
    if (b.size() < keys + 4) return "body too short";
    auto rd = [&](size_t p) {
        return static_cast<uint32_t>(b[p]) | (static_cast<uint32_t>(b[p + 1]) << 8) | (static_cast<uint32_t>(b[p + 2]) << 16) |
               (static_cast<uint32_t>(b[p + 3]) << 24);
    };
    size_t off = keys;
    const uint32_t dl = rd(off);
    off += 4;
    if (dl == 0 || (bounded && dl > 256)) return "domain length out of range";
    if (off + dl + 4 > b.size()) return "domain/url truncated";
    std::string domain(b.begin() + off, b.begin() + off + dl);
    off += dl;
    const uint32_t ul = rd(off);
    off += 4;
    if (ul == 0 || (bounded && ul > 1024)) return "url length out of range";
    if (off + ul != b.size()) return "url length mismatch";
    out.key.assign(b.begin(), b.begin() + 32);
    if (keys == 64) out.gateway_key.assign(b.begin() + 32, b.begin() + 64);
    else out.gateway_key.clear();
    out.domain = std::move(domain);
    out.url.assign(b.begin() + off, b.end());
    return std::string();
}

}  // namespace registry_key_proof
}  // namespace transaction
}  // namespace zoobc
