// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "node_commands.h"

using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Claim Node Registration Tool";
    config.description = "Claim a node's lock: the owner's own claim is an exit (as remove-node); another account's claim, proved by the node key, executes 40,320 blocks later unless the owner removes the node first (a claim on a leaving node is void). The node comes first (its proof line, or its key), then the claiming account's key.";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::ClaimNodeRegistration);
    config.params = {
        {"Node", "node_privkey", kNodeProofHelp, "", true, nullptr},
        {"Claimer private key", "owner_privkey", "The owner's or the claiming account's private key (64 hex chars), or - to read it from stdin", "", true, nullptr},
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
        return claim_node(params, owner.Value(), params.values[0], nullptr, nullptr, emit_error);
    } catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
}
