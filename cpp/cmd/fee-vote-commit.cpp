// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "node_commands.h"

using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Fee Vote Commitment Tool";
    config.description = "Commit a hashed transfer-fee vote in the first half of the snapshot cycle (a registry node's duty, signed with the node's key, fee 0).";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::FeeVoteCommitment);
    config.params = {
        {"Node key", "node_privkey", kNodeKeyHelp, "", true, nullptr},
        {"Vote hash", "vote_hash", "SHA3-256 hash of FeeVoteInfo (64 hex chars)", "", true, nullptr},
    };

    ParsedParams params;
    auto emit_error = make_emitter(params.json_output);
    int rc = parse_params(config, argc, argv, params, [&](const std::string& msg) { emit_error(msg); });
    if (rc != 0) return rc == -1 ? 0 : rc;
    emit_error = make_emitter(params.json_output);
    if (!init_sodium(emit_error)) return 1;

    try {
        if (params.values[1].length() != 64 || !is_hex_string(params.values[1]))
            return fail(emit_error, exit_code::USAGE, "Vote hash must be 64 hex characters (32 bytes)");
        return run_node_duty(params, config.tx_type, params.values[0], "node_privkey", TransactionUtil::GetFeeVoteCommitBodyBytes(hex_to_bytes(params.values[1])),
                             {{"vote_hash", params.values[1]}}, emit_error, "SUCCESS: Fee vote commitment transaction submitted!");
    } catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
}
