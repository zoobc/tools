// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "node_commands.h"

using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Remove Node Registration Tool";
    config.description = "The owner's exit. A registered node stays in the registry and keeps producing for the chain's exit hold (exit_cooldown_blocks: 40,320 blocks, seven days, on mainnet and testnet), then leaves with its lock less the exit's fee (paid from the lock to the longevity pool); 10 % less if it missed a turn or was suspended during the hold, or was missing at the exit. A queued node pays 10 % at once and gets the rest after the hold. The node comes first (its ZNK_ name will do), then the OWNER key.";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::RemoveNodeRegistration);
    config.params = {
        {"Node", "node_privkey", "the node's name (ZNK_...), as zoobc-node --show-node-key prints it; its proof line or its key (@<file>, -, @env) name it too", "", true, nullptr},
        {"Owner private key", "owner_privkey", "Owner's private key (64 hex chars), or - to read it from stdin", "", true, nullptr},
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
        return remove_node(params, owner.Value(), params.values[0], emit_error);
    } catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
}
