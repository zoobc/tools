// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "node_commands.h"

using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Fee Vote Reveal Tool";
    config.description = "Reveal the transfer-fee vote in the second half of the snapshot cycle (a registry node's duty, signed with the node's key, fee 0).";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::FeeVoteReveal);
    config.params = {
        {"Node key", "node_privkey", kNodeKeyHelp, "", true, nullptr},
        {"Recent block hash",   "recent_block_hash",   "Reference block hash (64 hex chars)", "", true, nullptr},
        {"Recent block height", "recent_block_height", "Reference block height",              "", true, nullptr},
        {"Fee vote",            "fee_vote",            "The fee scale this node votes for, a whole number from 1 to 100000000; 1000000 is the start and gives a base fee of 0.025 ZBC, which moves in proportion", "", true, nullptr},
    };

    ParsedParams params;
    auto emit_error = make_emitter(params.json_output);
    int rc = parse_params(config, argc, argv, params, [&](const std::string& msg) { emit_error(msg); });
    if (rc != 0) return rc == -1 ? 0 : rc;
    emit_error = make_emitter(params.json_output);
    if (!init_sodium(emit_error)) return 1;

    try {
        if (params.values[1].length() != 64 || !is_hex_string(params.values[1]))
            return fail(emit_error, exit_code::USAGE, "Recent block hash must be 64 hex characters (32 bytes)");
        zoobc::model::FeeVoteInfo vote;
        vote.recent_block_hash = hex_to_bytes(params.values[1]);
        vote.recent_block_height = static_cast<uint32_t>(parse_whole_u64(params.values[2], "recent_block_height", UINT32_MAX));
        vote.fee_vote = whole_param(params.values, 3);
        return run_node_duty(params, config.tx_type, params.values[0], "node_privkey", TransactionUtil::GetFeeVoteRevealBodyBytes(vote),
                             {{"fee_vote", vote.fee_vote}, {"recent_block_height", vote.recent_block_height}}, emit_error,
                             "SUCCESS: Fee vote reveal transaction submitted!");
    } catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
}
