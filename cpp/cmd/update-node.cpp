// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "node_commands.h"

using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Update Node Registration Tool";
    config.description = "Raise a node's locked balance (it is never lowered), or change the node to a new node key. The node comes first, then the OWNER key. A key change takes effect max_rollback_height + 1 blocks after the block that carries it; the node changes over by itself: keep both keys in node.conf (node_private_key the old one, node_next_private_key the new one) until then, and for one spine period and main_snapshot_min_height blocks after it.";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::NodeRegistrationUpdate);
    config.params = {
        {"Node", "node_privkey", (std::string("the node's ZNK_ name is enough, to raise the stake (the owner's key signs) and for a key change; or ") + kNodeProofHelp).c_str(), "", true, nullptr},
        {"Owner private key",  "owner_privkey",      "Owner's private key (64 hex chars), or - to read it from stdin", "", true, nullptr},
        {"New locked balance", "new_locked_balance", "New total locked balance (atomic units); never lower than the current one (a genesis registry node's is 0)", "", true, nullptr},
        {"New node key",       "new_node_privkey",   "Optional, to change the node's key: the NEW key's proof line, zoobc-node --node-proof <node.conf> --next --account <owner> (or @<file> holding it), or the new key: @<key file>, - (its text from stdin) or @env (ZBC_NEW_NODE_KEY)", "", false, nullptr},
    };

    ParsedParams params;
    auto emit_error = make_emitter(params.json_output);
    int rc = parse_params(config, argc, argv, params, [&](const std::string& msg) { emit_error(msg); });
    if (rc != 0) return rc == -1 ? 0 : rc;
    emit_error = make_emitter(params.json_output);
    if (!init_sodium(emit_error)) return 1;

    try {
        auto owner = derive_zbc_keypair(params.values[1]);
        if (owner.IsErr()) return fail(emit_error, exit_code::USAGE, owner.GetError().ToString());
        return update_node(params, owner.Value(), params.values[0], whole_param(params.values, 2), params.values.size() > 3 ? params.values[3] : std::string(),
                           nullptr, emit_error);
    } catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
}
