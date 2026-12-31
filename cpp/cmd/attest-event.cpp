// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "node_commands.h"

using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Attest Event Tool";
    config.description = "Oracle attestation (event_id -> value). A registry node attests an event with its node key, fee 0; the chain resolves it when two thirds (rounded up) of the counted registry nodes of the block before attest the same value. Of events the protocol does not define a node writes at most 8 attestations in 720 blocks; attesting one of them again replaces its value and counts too. The release authority attests from its own account and pays (the opening of the bridge, its guardian); the chain counts no other account. Body = u32 len + event_id + u32 len + value.";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::AttestEvent);
    config.params = {
        {"Sender key", "sender_privkey", kAttesterHelp, "", true, nullptr},
        {"Event id", "event_id", "Event id being attested", "", true, nullptr},
        {"Value", "value", "The attested value for that event", "", true, nullptr},
    };

    ParsedParams params;
    auto emit_error = make_emitter(params.json_output);
    int rc = parse_params(config, argc, argv, params, [&](const std::string& msg) { emit_error(msg); });
    if (rc != 0) return rc == -1 ? 0 : rc;
    emit_error = make_emitter(params.json_output);
    if (!init_sodium(emit_error)) return 1;

    try {
        return attest_event(params, params.values[0], nullptr, params.values[1], params.values[2], emit_error);
    } catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
}
