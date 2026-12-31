// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Cast a governance vote on an economic consensus parameter (SetConsensusParam, tx type 51).
//
// A vote is NOT a yes/no ballot: each registered node DECLARES the value it wants. Once per snapshot
// cycle, at the cycle's last block, every votable price moves to the AVERAGE over the counted seats
// (registered and not suspended): a seat's latest vote of the cycle counts, first limited to +20 % up,
// half down and the price's bounds, and a seat that did not vote counts as today's value (owner decision
// FP3, 2026-10-26). So a vote moves a price by at most its 1/n share of the step, nobody voting changes
// nothing, and a vote counts only in the cycle it is cast in. Internally every vote is an attestation of
// the event id "ZBCGOV1:<parameter>:<value>".
//
// Signed with the NODE's key, not the owner's: the sender is the node's own account (address type 17), which holds no
// balance and pays nothing. A vote cast with a key the node has since replaced no longer counts.
//
// The key: @<node.conf or key file>, ZBC_NODE_KEY or ZBC_KEY (the wallet's page names the second), standard input or JSON.
//
// GET /api/v1/governance/params shows each price's range a vote counts within, the votes of the cycle so
// far and the value the count would give now; /api/v1/governance/proposals lists every counted seat's vote.
#include "node_commands.h"

using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Governance — Vote on a consensus parameter";
    config.description = "Declare the value this node wants for a governable parameter (counted at the snapshot cycle's end: the average over the counted registry nodes, each vote within +20 % / half of today's value).";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::SetConsensusParam);
    config.params = {
        {"Node key", "node_privkey", "the node's key: @<file> (node.conf or a key file), @env (ZBC_NODE_KEY or ZBC_KEY), or - (ZBC_KEY, else from stdin): its text ed25519:<64 hex> or ml-dsa-44:<64 hex>; never the text itself", "", true, nullptr},
        {"Parameter", "parameter", "governable parameter name (see /api/v1/governance/params)", "", true, nullptr},
        {"Value", "value", "the value this node votes for (int64, raw units)", "", true, nullptr},
    };

    ParsedParams params;
    auto emit_error = make_emitter(params.json_output);
    int rc = parse_params(config, argc, argv, params, [&](const std::string& msg) { emit_error(msg); });
    if (rc != 0) return rc == -1 ? 0 : rc;
    emit_error = make_emitter(params.json_output);
    if (!init_sodium(emit_error)) return 1;

    try {
        const std::string& name = params.values[1];
        if (name.empty() || name.size() > 128) return fail(emit_error, exit_code::USAGE, "parameter name must be 1..128 characters");
        const int64_t value = whole_param(params.values, 2);
        std::vector<uint8_t> body;
        TransactionUtil::WriteUint32LE(body, static_cast<uint32_t>(name.size()));
        body.insert(body.end(), name.begin(), name.end());
        TransactionUtil::WriteUint64LE(body, static_cast<uint64_t>(value));
        return run_node_duty(params, config.tx_type, params.values[0], "node_privkey", body,
                             {{"parameter", name}, {"value", value}, {"event_id", "ZBCGOV1:" + name + ":" + std::to_string(value)}}, emit_error,
                             "SUCCESS: Governance vote cast!");
    } catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
}
