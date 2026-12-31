// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// What a command does with a node's key (release 0.7.2): reads it, shows it, proves it, and sends as the node. Shared by the
// zbc-node-* tools, the votes, the attestations and zbc-cli, so that one text is read one way everywhere. The key text, the
// proof line, the key hash and the signatures are the node's own code (zoobc/crypto/node_key_text.h, node_ownership.h).
//
// What may stand in a node argument's place:
//   -              the text from standard input (at a terminal it is typed, not shown)
//   @env           the text from the environment variable the command's help names
//   @<file>        a node key file, a node.conf, or a file that holds a proof line
//   ZBCNODE1:...   the proof `zoobc-node --node-proof` printed on the node: it holds nothing secret
//   ZNK_...        the node's name, where nothing has to be proven
// A key text (ed25519:<64 hex>, ml-dsa-44:<64 hex>) itself is refused on the command line (parse_params).
#ifndef ZOOBC_TOOLS_NODE_COMMANDS_H
#define ZOOBC_TOOLS_NODE_COMMANDS_H

#include "tx_common.h"

#include <fstream>
#include <optional>
#include <string>
#include <vector>

#include "zoobc/config/node_config.h"
#include "zoobc/crypto/node_key_text.h"
#include "zoobc/model/node_account.h"
#include "zoobc/transaction/duty_body.h"
#include "zoobc/transaction/fee_free_attestation.h"
#include "zoobc/transaction/node_ownership.h"

namespace txc {

namespace zc = zoobc::crypto;

inline const char* const kNodeKeyHelp =
    "the node's key: - (its text ed25519:<64 hex> or ml-dsa-44:<64 hex> from stdin), @<file> (a key file or node.conf) or @env (ZBC_NODE_KEY); never the text itself";
inline const char* const kNodeProofHelp =
    "the line ZBCNODE1:... that zoobc-node --node-proof <node.conf> --account <the account that signs this transaction> prints on the node (or @<file> holding it), "
    "or the node's key: @<key file or node.conf>, - (its text ed25519:<64 hex> or ml-dsa-44:<64 hex> from stdin) or @env (ZBC_NODE_KEY)";

struct NodeArg {
    std::optional<zc::NodeSigningKey> key;    // the key itself, or
    std::optional<zc::NodeProofText> proof;   // its proof, made on the node, or
    std::vector<uint8_t> name;                // the key hash alone; set in all three cases

    const zc::NodePublicKey* Public() const { return key ? &key->PublicKey() : proof ? &proof->key : nullptr; }
    std::string Name() const { return zc::ZoobcAddress::Encode(name, "ZNK"); }
    json Shown() const {   // the lines of `zoobc-node --show-node-key`, to compare
        json j = {{"name", Name()}, {"node_id", std::to_string(zc::NodeIdOfKeyHash(name))}};
        if (const auto* p = Public()) j["type"] = zc::NodeKeyTypeWord(p->Type());
        return j;
    }
};

inline std::string trimmed(const std::string& s) {
    const auto a = s.find_first_not_of(" \t\r\n"), b = s.find_last_not_of(" \t\r\n");
    return a == std::string::npos ? std::string() : s.substr(a, b - a + 1);
}

// Throws nothing and never repeats the text it read: it may be a secret.
inline zoobc::Result<NodeArg> read_node_arg(const std::string& given, const std::string& field, bool name_will_do = false) {
    auto bad = [&](const std::string& why) { return zoobc::Error{zoobc::ErrorCode::InvalidArgument, field + ": " + why}; };
    std::string text = trimmed(given);
    NodeArg a;
    if (text.size() > 1 && text[0] == '@') {
        const std::string path = text.substr(1);
        std::ifstream f(path);
        std::string first;
        if (!f || !std::getline(f, first)) return bad("cannot read " + path);
        if (is_node_proof(trimmed(first))) text = trimmed(first);
        else {
            auto k = zoobc::config::ConfigParser::LoadNodeKey(path);
            if (k.IsErr()) return bad(k.GetError().message);
            a.key = std::move(k.Value());
        }
    }
    if (!a.key) {
        if (is_node_proof(text)) {
            auto p = zc::ReadNodeProofText(text);
            if (p.IsErr()) return bad(p.GetError().message);
            a.proof = p.Value();
        } else if (zc::ZoobcAddress::IsFormatted(text, "ZNK")) {
            if (!name_will_do) return bad("a node's name proves nothing: give the node's proof (zoobc-node --node-proof) or its key");
            auto d = zc::ZoobcAddress::Decode(text);
            if (d.IsErr() || d.Value().size() != 32) return bad("not a valid ZNK_ name");
            a.name = d.Value();
            return a;
        } else {
            auto k = zc::NodeKeyFromText(text);
            if (k.IsErr()) return bad(k.GetError().message);
            a.key = std::move(k.Value());
        }
    }
    const auto& h = a.Public()->Hash();
    a.name.assign(h.begin(), h.end());
    return a;
}

inline void show_node(const std::string& what, const NodeArg& a, bool with_id = true) {
    const auto* p = a.Public();
    std::cerr << what << ": " << (p ? "type " + std::string(zc::NodeKeyTypeWord(p->Type())) + ", " : std::string()) << "name " << a.Name();
    if (with_id) std::cerr << ", node id " << zc::NodeIdOfKeyHash(a.name);
    std::cerr << (p ? " (compare with zoobc-node --show-node-key <node.conf> on the node)" : "") << std::endl;
}

// The proof a body carries (message ‖ typed signature) that the holder of `a` agrees to `account`: made here with the key, or
// the one the node printed, which must be good for exactly this account and still young enough. 0 with *out set, or the exit code.
inline int node_ownership_proof(const NodeArg& a, const std::string& field, const std::vector<uint8_t>& account, const ParsedParams& params,
                                const BlockInfo* at, std::vector<uint8_t>* out, const std::function<void(const std::string&)>& emit_error) {
    if (a.key) {
        auto made = build_proof_of_ownership(account, *a.key, params.api_url, at);
        if (made.IsErr()) return fail(emit_error, made.GetError().code == zoobc::ErrorCode::NetworkError ? exit_code::UNREACHABLE : exit_code::INTERNAL, made.GetError().ToString());
        *out = made.Value();
        return 0;
    }
    const auto& p = *a.proof;
    if (at) return fail(emit_error, exit_code::USAGE, field + ": the node's proof names its block already: leave --block-height and --block-hash out");
    const std::string again = "make it again on the node: zoobc-node --node-proof <node.conf> --account " +
                              zc::ZoobcAddress::Encode(std::vector<uint8_t>(account.begin() + 4, account.end()), "ZBC") + " (with --next for a key change)";
    if (p.message.size() != account.size() + 36 || !std::equal(account.begin(), account.end(), p.message.begin()))
        return fail(emit_error, exit_code::USAGE, field + ": this proof was made for another account than the one that signs here; " + again);
    if (auto good = zc::VerifyNodeSignature(p.key, zoobc::transaction::kNodeOwnershipDomain, p.message, p.signature); good.IsErr())
        return fail(emit_error, exit_code::VERIFY_FAILED, field + ": the proof's signature is not the node key's; " + again);
    const size_t n = p.message.size();
    const uint32_t height = p.message[n - 4] | p.message[n - 3] << 8 | p.message[n - 2] << 16 | static_cast<uint32_t>(p.message[n - 1]) << 24;
    if (!params.offline) {
        const BlockInfo tip = fetch_latest_block(params.api_url);
        if (!tip.valid) return fail(emit_error, tip.answered ? exit_code::INTERNAL : exit_code::UNREACHABLE, "Failed to fetch latest block from " + params.api_url);
        if (static_cast<uint64_t>(tip.height) + 1 > static_cast<uint64_t>(height) + zoobc::transaction::kProofLifeBlocks)
            return fail(emit_error, exit_code::USAGE, field + ": this proof names block " + std::to_string(height) + " and the chain is at " +
                        std::to_string(tip.height) + ": it is too old (" + std::to_string(zoobc::transaction::kProofLifeBlocks) + " blocks at most); " + again);
    }
    *out = p.message;
    out->insert(out->end(), p.signature.begin(), p.signature.end());
    return 0;
}

// ---- the four commands an owner sends about a node ----

inline std::vector<uint8_t> zbc_account(const zc::KeyPair& k) {
    return TransactionUtil::BuildAccountAddress(TransactionUtil::ACCOUNT_TYPE_ZBC, k.public_key);
}

inline int register_node(const ParsedParams& params, const zc::KeyPair& owner, const std::string& node, int64_t locked, const BlockInfo* at,
                         const std::function<void(const std::string&)>& emit_error) {
    auto a = read_node_arg(node, "node_privkey");
    if (a.IsErr()) return fail(emit_error, exit_code::USAGE, a.GetError().message);
    if (locked <= 0) return fail(emit_error, exit_code::USAGE, "locked_balance must be positive");
    const auto account = zbc_account(owner);
    std::vector<uint8_t> proof;
    if (int rc = node_ownership_proof(a.Value(), "node_privkey", account, params, at, &proof, emit_error)) return rc;
    show_node("Registering the node", a.Value());
    const json extra = {{"node", a.Value().Shown()}, {"node_name", a.Value().Name()}, {"owner_address", zc::ZoobcAddress::Encode(owner.public_key, "ZBC")}};
    return run_transaction(params, static_cast<uint32_t>(zoobc::TransactionType::NodeRegistration), owner.public_key, {},
                           TransactionUtil::GetNodeRegistrationBodyBytes(a.Value().Public()->Typed(), account, locked, proof), owner, KeyType::ZBC, extra,
                           emit_error, "SUCCESS: node registration submitted!");
}

// What a key change costs, in blocks, from the node's GET /api/v1/blockchain/fee-params (the chain's own parameters). 0: not known here.
struct KeyChangeCost { uint64_t delay = 0, round = 0, placement = 0, seconds = 0; };
inline KeyChangeCost fetch_key_change_cost(const ParsedParams& params) {
    KeyChangeCost c;
    if (params.offline) return c;
    try {
        const ApiTarget t = parse_api_url(params.api_url);
        auto res = with_api_client(t, [&](auto& cl) { return cl.Get((t.path_prefix + "/api/v1/blockchain/fee-params").c_str()); });
        const json j = res && res->status == 200 ? json::parse(res->body, nullptr, false) : json();
        auto of = [&](const char* k) { return j.is_object() && j.contains(k) && j[k].is_number_unsigned() ? j[k].get<uint64_t>() : 0; };
        c = {of("node_key_change_delay_blocks"), of("storage_proof_epoch_blocks"), of("storage_placement_period_blocks"), of("block_time_interval")};
    } catch (const std::exception&) {}
    return c;
}
// "721 blocks, about 3.0 hours"
inline std::string blocks_words(uint64_t blocks, uint64_t seconds) {
    std::string s = grouped_thousands(blocks) + " blocks";
    if (!seconds) return s;
    const double h = static_cast<double>(blocks) * static_cast<double>(seconds) / 3600;
    char b[48];
    if (h < 1.5) std::snprintf(b, sizeof b, ", about %.0f minutes", h * 60);
    else if (h < 48) std::snprintf(b, sizeof b, ", about %.0f hours", h);
    else std::snprintf(b, sizeof b, ", about %.0f days", h / 24);
    return s + b;
}
// What whoever changes a node's key must know before it is sent (design of 0.7.2, section 2, "What a key change does").
inline std::vector<std::string> key_change_notes(const KeyChangeCost& c) {
    return {
        (c.delay ? "The change takes effect " + blocks_words(c.delay, c.seconds) + ", after the block that carries it. "
                 : std::string("The change takes effect max_rollback_height + 1 blocks after the block that carries it. ")) +
            "Until then the node works with its old key, which must stay in node.conf: node_private_key is the old key, node_next_private_key "
            "the new one. The node changes over by itself. Keep both lines for one spine period and main_snapshot_min_height blocks after the change too.",
        "The storage round in which the change takes effect" + (c.round ? " (a round is " + blocks_words(c.round, c.seconds) + ")" : std::string()) +
            " is a missed round for the node. The next one can be missed too if the node has not fetched its new share of the archive in time.",
        "After the change the node is asked for no stored files, and earns nothing for them, until the next placement period begins" +
            (c.placement ? ": up to " + blocks_words(c.placement, c.seconds) + "." : std::string(".")),
        "Votes cast with the old key stop counting: cast a price vote, a release veto and an open transfer-fee vote again.",
        "The replaced key can never be used again, by this node or any other.",
    };
}

inline int update_node(const ParsedParams& params, const zc::KeyPair& owner, const std::string& node, int64_t locked, const std::string& new_node,
                       const BlockInfo* at, const std::function<void(const std::string&)>& emit_error) {
    const bool change = !trimmed(new_node).empty();
    auto now = read_node_arg(node, "node_privkey", true);
    if (now.IsErr()) return fail(emit_error, exit_code::USAGE, now.GetError().message);
    // Only a lower stake is refused by the node; a genesis node locks nothing, so its owner changes the key with 0.
    if (locked < 0) return fail(emit_error, exit_code::USAGE, "locked_balance must not be negative");
    if (locked == 0 && !change)
        return fail(emit_error, exit_code::USAGE, "locked_balance must be positive, or give new_node_privkey to change the node's key");
    NodeArg next;
    if (change) {
        auto n = read_node_arg(new_node, "new_node_privkey");
        if (n.IsErr()) return fail(emit_error, exit_code::USAGE, n.GetError().message);
        next = std::move(n.Value());
        if (next.name == now.Value().name) return fail(emit_error, exit_code::USAGE, "new_node_privkey is the node's present key: nothing to change");
    }
    // Rule node_raise_by_owner: a node named by its ZNK_ name alone, and no new key: the owner's raise, without a proof.
    const bool by_owner = !change && !now.Value().Public();
    if (by_owner) {
        if (at) return fail(emit_error, exit_code::USAGE, "a raise of a node given by its name carries no proof, so it names no block: leave --block-height and --block-hash out");
        uint32_t from = 0;
        if (node_rule_active(params, "node_raise_by_owner", &from) == 0)
            return fail(emit_error, exit_code::USAGE, "node_privkey: this chain does not take a raise without the node's proof" +
                        (from ? " before block " + std::to_string(from) : std::string()) + ": give the node's proof (zoobc-node --node-proof) or its key");
    }
    std::vector<uint8_t> proof;   // the new key's: the old one may be lost or stolen
    if (!by_owner) if (int rc = node_ownership_proof(change ? next : now.Value(), change ? "new_node_privkey" : "node_privkey", zbc_account(owner), params, at, &proof, emit_error)) return rc;
    show_node("The node", now.Value(), !change);
    json extra = {{"node", now.Value().Shown()}, {"node_name", now.Value().Name()}, {"owner_address", zc::ZoobcAddress::Encode(owner.public_key, "ZBC")},
                  {"locked_balance", locked}};
    std::string said = "SUCCESS: node update submitted!";
    if (change) {
        show_node("Its new key", next, false);
        // A node keeps the id it registered with, so neither key's hash says it here.
        extra["node"].erase("node_id");
        extra["new_node_key"] = next.Shown();
        extra["new_node_key"].erase("node_id");
        extra["new_node_name"] = next.Name();
        const auto notes = key_change_notes(fetch_key_change_cost(params));
        extra["key_change"] = notes;
        std::cerr << "Before you send it, what this key change means:" << std::endl;
        for (const auto& n : notes) std::cerr << "  - " << n << std::endl;
        said = "SUCCESS: node key change submitted!";
    }
    return run_transaction(params, static_cast<uint32_t>(zoobc::TransactionType::NodeRegistrationUpdate), owner.public_key, {},
                           by_owner ? TransactionUtil::GetNodeRaiseBodyBytes(now.Value().name, locked) :
                           TransactionUtil::GetUpdateNodeRegistrationBodyBytes(now.Value().name, locked, proof, change ? next.Public()->Typed() : std::vector<uint8_t>{}),
                           owner, KeyType::ZBC, extra, emit_error, said);
}

// `node_owner`: the node's registered owner when the arguments name it, else it is asked of the node.
inline int claim_node(ParsedParams& params, const zc::KeyPair& claimer, const std::string& node, const BlockInfo* at, const std::vector<uint8_t>* node_owner,
                      const std::function<void(const std::string&)>& emit_error) {
    auto a = read_node_arg(node, "node_privkey");
    if (a.IsErr()) return fail(emit_error, exit_code::USAGE, a.GetError().message);
    std::vector<uint8_t> proof;
    if (int rc = node_ownership_proof(a.Value(), "node_privkey", zbc_account(claimer), params, at, &proof, emit_error)) return rc;
    auto notice = build_claim_notice(params.api_url, a.Value().name, claimer.public_key, !params.offline && !(at && node_owner), node_owner);
    if (notice.IsErr())
        return fail(emit_error, notice.GetError().code == zoobc::ErrorCode::NotFound ? exit_code::NOT_FOUND : exit_code::UNREACHABLE, notice.GetError().ToString());
    params.message_text = notice.Value().message;
    show_node("Claiming the node", a.Value(), false);
    json extra = {{"node", a.Value().Shown()}, {"node_name", a.Value().Name()}, {"claimer_address", zc::ZoobcAddress::Encode(claimer.public_key, "ZBC")}};
    extra["node"].erase("node_id");
    return run_transaction(params, static_cast<uint32_t>(zoobc::TransactionType::ClaimNodeRegistration), claimer.public_key, notice.Value().recipient,
                           TransactionUtil::GetClaimNodeRegistrationBodyBytes(a.Value().name, proof), claimer, KeyType::ZBC, extra, emit_error,
                           "SUCCESS: node claim submitted!");
}

// Nothing is proven: the owner's signature is enough, so the node's name will do.
inline int remove_node(const ParsedParams& params, const zc::KeyPair& owner, const std::string& node, const std::function<void(const std::string&)>& emit_error) {
    auto a = read_node_arg(node, "node_privkey", true);
    if (a.IsErr()) return fail(emit_error, exit_code::USAGE, a.GetError().message);
    show_node("Removing the node", a.Value(), false);
    json extra = {{"node", a.Value().Shown()}, {"node_name", a.Value().Name()}, {"owner_address", zc::ZoobcAddress::Encode(owner.public_key, "ZBC")}};
    extra["node"].erase("node_id");
    return run_transaction(params, static_cast<uint32_t>(zoobc::TransactionType::RemoveNodeRegistration), owner.public_key, {},
                           TransactionUtil::GetRemoveNodeRegistrationBodyBytes(a.Value().name), owner, KeyType::ZBC, extra, emit_error,
                           "SUCCESS: node removal submitted!");
}

// ---- what a node sends from its own account (address type 17) ----

inline int run_node_duty(const ParsedParams& params, uint32_t tx_type, const std::string& key_text, const std::string& field, const std::vector<uint8_t>& body,
                         json extra, const std::function<void(const std::string&)>& emit_error, const std::string& said) {
    auto a = read_node_arg(key_text, field);
    if (a.IsErr()) return fail(emit_error, exit_code::USAGE, a.GetError().message);
    if (!a.Value().key) return fail(emit_error, exit_code::USAGE, field + ": the node's key signs this itself; its proof line does not");
    if (params.fee != 0 && zoobc::IsFeeFreeDutyType(static_cast<zoobc::TransactionType>(tx_type)))
        return fail(emit_error, exit_code::USAGE, "a node's own account pays nothing: leave --fee out (0)");
    if (params.survival != 0 || params.escrow.active)
        return fail(emit_error, exit_code::USAGE, "a node's own account holds no coins: --survival and --escrow-* do not go with it");
    show_node("Signing as the node", a.Value(), false);
    extra["node_name"] = a.Value().Name();
    extra["node_key_type"] = zc::NodeKeyTypeWord(a.Value().Public()->Type());
    const NodeSender sender{*a.Value().key};
    return run_transaction(params, tx_type, {}, {}, body, {}, KeyType::ZBC, extra, emit_error, said, extra, &sender);
}

// An event attestation. Who signs decides: a node's key (its text, or @<file>) attests any event for its node, fee 0 (one the
// protocol does not define under rule node_attests_any_event); an account's key (64 hex) attests any other event and pays (apply_attest_default_fee). `from`: the account of an
// --unsigned file, whose key is not here.
inline int attest_event(ParsedParams& params, const std::string& key, const zc::KeyPair* from, const std::string& event_id, const std::string& value,
                        const std::function<void(const std::string&)>& emit_error) {
    if (event_id.empty()) return fail(emit_error, exit_code::USAGE, "event_id must not be empty");
    std::vector<uint8_t> body;
    for (const std::string* part : {&event_id, &value}) {
        TransactionUtil::WriteUint32LE(body, static_cast<uint32_t>(part->size()));
        body.insert(body.end(), part->begin(), part->end());
    }
    const uint32_t type = static_cast<uint32_t>(zoobc::TransactionType::AttestEvent);
    json extra = {{"event_id", event_id}, {"value", value}};
    if (!from && (is_node_key_text(key) || is_node_proof(key) || (!key.empty() && key[0] == '@'))) {
        int rc = 0;
        const bool protocol = zoobc::transaction::IsFeeFreeAttestationId(event_id, [&](const char* rule) {
            bool on = params.offline;   // no node to ask: the chain judges it
            if (rc == 0 && !params.offline) rc = rule_form(params, rule, &on, emit_error);
            return rc == 0 && on;
        });
        if (rc) return rc;
        if (!protocol && (!params.offline || params.rule_forms.count("node_attests_any_event"))) {   // offline: as stated with --rule, else the chain judges it
            bool any = false;
            if (int arc = rule_form(params, "node_attests_any_event", &any, emit_error)) return arc;
            if (!any)
                return fail(emit_error, exit_code::USAGE, "a node attests only the events the protocol itself defines (bridge, release, archive and outside-source ids) on "
                            "this chain, and this is none of them (rule node_attests_any_event is not in force); nothing was signed");
        }
        if (!protocol && (event_id.size() > zoobc::transaction::duty_body::AttestLimits(event_id).id || value.size() > zoobc::transaction::duty_body::AttestLimits(event_id).value))
            return fail(emit_error, exit_code::USAGE, "an event id is at most " + std::to_string(zoobc::transaction::duty_body::AttestLimits(event_id).id) +
                        " bytes and its value at most " + std::to_string(zoobc::transaction::duty_body::AttestLimits(event_id).value) + "; nothing was signed");
        return run_node_duty(params, type, key, "sender_privkey", body, extra, emit_error, "SUCCESS: event attested!");
    }
    zc::KeyPair kp;
    if (from) kp = *from;
    else {
        auto k = derive_zbc_keypair(key);
        if (k.IsErr()) return fail(emit_error, exit_code::USAGE, k.GetError().ToString());
        kp = k.Value();
    }
    if (int rc = apply_attest_default_fee(params, event_id, emit_error, body.size())) return rc;
    extra["sender_address"] = zc::ZoobcAddress::Encode(kp.public_key, "ZBC");
    return run_transaction(params, type, kp.public_key, {}, body, kp, KeyType::ZBC, extra, emit_error, "SUCCESS: event attested!", extra);
}
inline const char* const kAttesterHelp =
    "a registry node's key, fee 0: @<file> (a key file or node.conf) or its text ed25519:<64 hex> / ml-dsa-44:<64 hex> "
    "in ZBC_KEY (@env) or --json-input, never on the command line; or the release authority's private key (64 hex), which pays";

// A node named in an argument that is not secret: its ZNK_ name, its key hash (64 hex) or its public key with its type (66 or
// 2,626 hex, as zoobc-node --show-node-key prints it). The key hash.
inline zoobc::Result<std::vector<uint8_t>> decode_node_name(const std::string& text) {
    if (is_hex_string(text) && (text.size() == 66 || text.size() == 2626)) {
        auto k = zc::NodePublicKey::FromTyped(hex_to_bytes(text));
        if (k.IsErr()) return zoobc::Error{k.GetError()};
        return std::vector<uint8_t>(k.Value().Hash().begin(), k.Value().Hash().end());
    }
    if (zc::ZoobcAddress::IsFormatted(text, "ZNK") || (text.size() == 64 && is_hex_string(text))) return decode_registry_key(text);
    return zoobc::Error{zoobc::ErrorCode::ValidationError, "a node is named by its ZNK_ name, its key hash (64 hex) or its public key with its type (66 or 2,626 hex)"};
}

}  // namespace txc
#endif
