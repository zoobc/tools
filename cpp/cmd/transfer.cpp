// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "tx_common.h"

using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    note_typed(argc, argv);   // --liquid is read here, before parse_params
    enable_address_announcement();   // each address read is said on stderr before signing (a terminal, or ZBC_ANNOUNCE_ADDRESSES)
    // Optional: --liquid <minutes> turns this into a LiquidPayment that vests over time (of ZBC, or of the coin --token
    // names: a liquid payment carries its coin, so --token is read only then).
    uint64_t liquid_minutes = 0; bool liquid = false;
    std::vector<char*> av;
    for (int i = 0; i < argc; i++) {
        if (std::string(argv[i]) == "--liquid") {
            const bool json_out = std::none_of(argv, argv + argc, [](const char* a) { return std::string(a) == "-v" || std::string(a) == "--verbose"; });
            if (i + 1 >= argc) return fail(make_emitter(json_out), exit_code::USAGE, "--liquid requires a value (minutes)");
            try { liquid_minutes = parse_whole_u64(argv[i + 1], "--liquid"); }
            catch (const std::exception& e) { return fail(make_emitter(json_out), exit_code::USAGE, e.what()); }
            liquid = true; i++; continue;
        }
        av.push_back(argv[i]);
    }
    argc = static_cast<int>(av.size()); argv = av.data();

    ToolConfig config;
    config.name = "ZooBC Transfer Tool";
    config.description = "Send ZBC coins from one account to another. --liquid <minutes> streams the amount over that many "
                         "minutes instead (a LiquidPayment), of ZBC or of the coin --token <id> names.";
    config.tx_type = static_cast<uint32_t>(liquid ? zoobc::TransactionType::LiquidPayment
                                                   : zoobc::TransactionType::SendZBC);
    config.has_recipient = true;
    config.supports_multi_key = true;
    config.takes_token = liquid;
    config.params = {
        {"Sender private key", "sender_privkey", "Sender's private key (64 hex chars; 128 for a Cardano extended key with --ada)", "", true, nullptr},
        {"Recipient address",  "recipient",      "Recipient address (ZBC_/0x/1.../bc1...); a node's ZNK_ name receives nothing", "", true, nullptr},
        {"Amount (atomic units)", "amount",       "Amount (atomic units, 1 ZBC = 100000000)", "", true, nullptr},
    };

    ParsedParams params;
    auto emit_error = make_emitter(params.json_output);
    int rc = parse_params(config, argc, argv, params, [&](const std::string& msg) { emit_error(msg); });
    if (rc != 0) return rc == -1 ? 0 : rc;
    emit_error = make_emitter(params.json_output);  // Refresh after parse

    if (!init_sodium(emit_error)) return 1;

    try {
        // Derive sender keys
        auto keys_result = derive_sender_keys(params.values[0], params.sender_type);
        if (!keys_result.IsOk()) return fail(emit_error, exit_code::USAGE, keys_result.GetError().ToString());
        auto sender = keys_result.Value();

        // Parse recipient address
        auto recip_result = parse_address(params.values[1], params.chain);
        if (!recip_result.IsOk())
            return fail(emit_error, exit_code::USAGE, "Invalid recipient address: " + recip_result.GetError().ToString());
        auto recipient = recip_result.Value();

        // Parse amount
        int64_t amount = whole_param(params.values, 2);
        if (amount < 0) return fail(emit_error, exit_code::USAGE, "Amount cannot be negative");

        // Build body (liquid payment carries amount + vesting minutes)
        auto body_bytes = liquid
            ? TransactionUtil::GetLiquidPaymentBodyBytes(amount, liquid_minutes, params.token_id)
            : TransactionUtil::GetSendZBCBodyBytes(amount);

        // Format recipient display
        std::string recipient_display = recipient.display;
        if (const std::string own = zooBC_text(recipient.address); !own.empty()) recipient_display = own;

        // Extra fields for JSON success output
        json extra = {
            {"sender", sender.formatted},
            {"sender_type", sender.type_label},
            {"recipient", recipient_display},
            {"recipient_type", recipient.type_label},
            {"amount", amount}
        };
        if (!recipient.note.empty()) { extra["recipient_note"] = recipient.note; std::cerr << recipient.note << std::endl; }
        if (liquid) { extra["liquid_minutes"] = liquid_minutes; if (params.token_id != 0) extra["token_id"] = std::to_string(params.token_id); }

        std::string verbose_msg = "SUCCESS: Transfer transaction submitted!";

        return run_transaction(
            params, config.tx_type,
            sender.keypair.public_key,
            recipient.address,
            body_bytes,
            sender.keypair,
            sender.type,
            extra, emit_error, verbose_msg);

    } catch (const std::exception& e) {
        // Only argument parsing throws here (run_transaction reports its own errors): a usage error.
        return fail(emit_error, exit_code::USAGE, e.what());
    }
}
