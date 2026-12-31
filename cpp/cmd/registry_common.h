// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Shared body builders for the on-chain infrastructure registries (gateway / archival / relay).
//
// All three "register" bodies share the same tail — a length-prefixed domain then a length-prefixed
// url — and all three "unregister" bodies are just the 32-byte key. Keeping the layout in one place
// means the six tools cannot drift from each other, and a change to the wire format is one edit.
//
//   RegisterGateway   (36) : gateway_key(32) | u32 domain_len | domain | u32 url_len | url
//   UnregisterGateway (38) : gateway_key(32)
//   RegisterArchival  (46) : node_public_key(32) | u32 domain_len | domain | u32 url_len | url
//   UnregisterArchival(47) : node_public_key(32)
//   RegisterRelay     (48) : relay_key(32) | gateway_key(32) | u32 domain_len | domain | u32 url_len | url
//   UnregisterRelay   (49) : relay_key(32)
//
// Lengths are little-endian uint32, matching the executors' rd_u32 in transaction_executor.cpp.
//
// Rule registry_key_proof_of_possession (0.6.3): RegisterGateway and RegisterRelay end with a 64-byte Ed25519 signature
// by the registered key (the gateway's, the relay's) over "ZBC-REGISTER-GATEWAY" / "ZBC-REGISTER-RELAY" || the chain's
// genesis hash || the sender's account || the body before it (include/zoobc/transaction/registry_key_proof.h). A chain
// where the rule is not active refuses the extra 64 bytes; a chain where it is refuses a body without them.
#ifndef ZOOBC_TOOLS_REGISTRY_COMMON_H
#define ZOOBC_TOOLS_REGISTRY_COMMON_H

#include "tx_common.h"
#include "zoobc/common/chain_identity.h"
#include "zoobc/transaction/registry_key_proof.h"

#include <string>
#include <vector>
#include <cstdint>

namespace txc {

inline void reg_put_u32(std::vector<uint8_t>& b, uint32_t v) {
    for (int i = 0; i < 4; ++i) { b.push_back(static_cast<uint8_t>(v & 0xff)); v >>= 8; }
}

inline void reg_put_lenstr(std::vector<uint8_t>& b, const std::string& s) {
    reg_put_u32(b, static_cast<uint32_t>(s.size()));
    b.insert(b.end(), s.begin(), s.end());
}

// key(32) [| key2(32)] | u32 len | domain | u32 len | url
inline std::vector<uint8_t> reg_body(const std::vector<uint8_t>& key,
                                     const std::string& domain, const std::string& url,
                                     const std::vector<uint8_t>* key2 = nullptr) {
    std::vector<uint8_t> b;
    b.insert(b.end(), key.begin(), key.end());
    if (key2) b.insert(b.end(), key2->begin(), key2->end());
    reg_put_lenstr(b, domain);
    reg_put_lenstr(b, url);
    return b;
}

inline std::vector<uint8_t> unreg_body(const std::vector<uint8_t>& key) {
    return std::vector<uint8_t>(key.begin(), key.end());
}

// Appends the registered key's proof to a RegisterGateway / RegisterRelay body. `registered_privkey` is that key's
// private key (64 hex), empty when not given. Whether the rule applies to the block the registration goes into is asked
// of the node, or stated with --rule offline (rule_form: never guessed). Returns 0, or the exit code after reporting why
// nothing was built:
//  - no private key, and the rule applies: refused (the chain would refuse the registration);
//  - a private key that is not the registered key's: refused;
//  - a private key, and the rule does not apply yet: the body is left as the chain takes it now, and the
//    result says so;
//  - otherwise the proof is signed for the chain this run signs for and checked with the node's own verifier.
// `key_proof_hex` is a proof the registered key made elsewhere (zbc-cli registration-proof, on the box that holds that
// key), 128 hex, empty when not given: it takes the private key's place, so the account that registers never holds the
// registered key; it is checked with the node's own verifier for this sender, this chain, this key, domain and url.
inline int add_registry_key_proof(const ParsedParams& params, zoobc::TransactionType type, const std::vector<uint8_t>& sender_public_key,
                                  const std::vector<uint8_t>& registered_key, const std::string& registered_privkey,
                                  std::vector<uint8_t>& body, json& extra, const std::function<void(const std::string&)>& emit_error,
                                  const std::string& key_proof_hex = std::string()) {
    namespace rkp = zoobc::transaction::registry_key_proof;
    const char* rule = "registry_key_proof_of_possession";
    const std::string what = type == zoobc::TransactionType::RegisterRelay ? "relay" : "gateway";
    uint32_t from = 0;
    bool on = false;   // the form of the block the registration goes into: asked of the node, or stated with --rule
    if (int rc = rule_form(params, rule, &on, emit_error, &from)) return rc;
    const std::string not_yet = from > 0 ? "before height " + std::to_string(from) : "at the block it goes into";
    if (!key_proof_hex.empty()) {
        if (!registered_privkey.empty())
            return fail(emit_error, exit_code::USAGE, "give the " + what + " key's private key or a key proof made with it, not both");
        if (key_proof_hex.size() != 2 * rkp::kSignatureBytes || !is_hex_string(key_proof_hex))
            return fail(emit_error, exit_code::USAGE, "key_proof must be the 64-byte proof as 128 hex characters (zbc-cli registration-proof prints it)");
        if (!on)
            return fail(emit_error, exit_code::USAGE, "this chain does not take a key proof " + not_yet + " (rule " + rule + "): register without it");
        if (!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
        const auto& ctx = signing_context();
        if (ctx.version != 2 || ctx.genesis_hash.size() != 32)
            return fail(emit_error, exit_code::USAGE, "the " + what + " key's proof binds the chain's genesis hash; name the chain (--genesis <hex>), not v1");
        if (!zoobc::chain::Identity::SetGenesisHash(ctx.genesis_hash))
            return fail(emit_error, exit_code::INTERNAL, "this run already signs for another chain");
        const std::vector<uint8_t> sender = sender_account_of(KeyType::ZBC, sender_public_key);
        const auto proof = hex_to_bytes(key_proof_hex);
        std::vector<uint8_t> proved = body;
        proved.insert(proved.end(), proof.begin(), proof.end());
        const std::string why = rkp::Check(type, sender, proved, nullptr);   // the node's own verifier
        if (!why.empty())
            return fail(emit_error, exit_code::VERIFY_FAILED, "the key proof was not made by the " + what + " key for this registration (this "
                        "sender, this chain, this key, domain and url): " + why + "; nothing was signed");
        body = std::move(proved);
        extra["key_proof"] = "made by the " + what + " key (given)";
        return 0;
    }
    if (registered_privkey.empty()) {
        if (on)
            return fail(emit_error, exit_code::USAGE, "this chain requires the " + what + " key's signature on the registration (rule " + rule +
                        "): give the " + what + " key's private key (" + what + "_privkey) or the proof it made (key_proof); nothing was signed");
        extra["key_proof"] = "none (the chain does not take one " + not_yet + ")";
        return 0;
    }
    auto kp = derive_zbc_keypair(registered_privkey);
    if (!kp.IsOk()) return fail(emit_error, exit_code::USAGE, what + "_privkey: " + kp.GetError().ToString());
    if (kp.Value().public_key != registered_key)
        return fail(emit_error, exit_code::USAGE, what + "_privkey is not the private key of the " + what + " key named (" +
                    bytes_to_hex(registered_key) + "); nothing was signed");
    if (!on) {
        extra["key_proof"] = "not added: the chain does not take it " + not_yet;
        return 0;
    }
    if (!ensure_signing_context(params.api_url, params.genesis_hex, emit_error)) return last_exit_code();
    const auto& ctx = signing_context();
    if (ctx.version != 2 || ctx.genesis_hash.size() != 32)
        return fail(emit_error, exit_code::USAGE, "the " + what + " key's proof binds the chain's genesis hash; name the chain (--genesis <hex>), not v1");
    if (!zoobc::chain::Identity::SetGenesisHash(ctx.genesis_hash))
        return fail(emit_error, exit_code::INTERNAL, "this run already signs for another chain");
    const std::vector<uint8_t> sender = sender_account_of(KeyType::ZBC, sender_public_key);
    auto sig = zoobc::crypto::Signature::Sign(rkp::Message(type, sender, body), kp.Value().private_key);
    if (sig.IsErr() || sig.Value().size() != rkp::kSignatureBytes)
        return fail(emit_error, exit_code::INTERNAL, "signing the " + what + " key's proof failed");
    std::vector<uint8_t> proved = body;
    proved.insert(proved.end(), sig.Value().begin(), sig.Value().end());
    const std::string why = rkp::Check(type, sender, proved, nullptr);   // the node's own verifier
    if (!why.empty()) return fail(emit_error, exit_code::INTERNAL, "the " + what + " key's proof does not verify: " + why);
    body = std::move(proved);
    extra["key_proof"] = "signed by the " + what + " key";
    return 0;
}

// The registered key's proof over a RegisterGateway / RegisterRelay body without it, for the account `sender` (typed) on the
// chain chain::Identity names: the 64-byte signature the body then ends with, checked with the node's own verifier.
inline zoobc::Result<std::vector<uint8_t>> registry_key_proof_for(zoobc::TransactionType type, const std::vector<uint8_t>& sender,
                                                                const std::vector<uint8_t>& unsigned_body,
                                                                const std::vector<uint8_t>& registered_private_key) {
    namespace rkp = zoobc::transaction::registry_key_proof;
    auto sig = zoobc::crypto::Signature::Sign(rkp::Message(type, sender, unsigned_body), registered_private_key);
    if (sig.IsErr() || sig.Value().size() != rkp::kSignatureBytes) return zoobc::Error{zoobc::ErrorCode::Internal, "signing the key proof failed"};
    std::vector<uint8_t> proved = unsigned_body;
    proved.insert(proved.end(), sig.Value().begin(), sig.Value().end());
    const std::string why = rkp::Check(type, sender, proved, nullptr);
    if (!why.empty()) return zoobc::Error{zoobc::ErrorCode::Internal, "the key proof does not verify: " + why};
    return sig.Value();
}

}  // namespace txc
#endif
