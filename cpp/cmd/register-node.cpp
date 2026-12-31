// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "node_commands.h"

using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Node Registration Tool";
    config.description = "Register a new node on the ZooBC network. The node comes first (its proof line, or its key), then the OWNER key. The proof line lets the owner sign on another machine than the node.";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::NodeRegistration);
    config.params = {
        {"Node", "node_privkey", kNodeProofHelp, "", true, nullptr},
        {"Owner private key", "owner_privkey",  "Owner's private key (64 hex chars), or - to read it from stdin", "", true, nullptr},
        {"Locked balance",    "locked_balance", "Amount to lock (atomic units)",      "", true, nullptr},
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
        return register_node(params, owner.Value(), params.values[0], whole_param(params.values, 2), nullptr, emit_error);
    } catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
}
