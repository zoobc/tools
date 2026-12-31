// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "tx_common.h"

using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Remove Account Dataset Tool";
    config.description = "Deactivate a key-value property on an account.";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::RemoveAccountDataset);
    config.has_recipient = true;
    config.params = {
        {"Setter private key",  "setter_privkey", "Setter's private key (64 hex chars)", "", true, nullptr},
        {"Recipient address",   "recipient",      "Account to remove property from",     "", true, nullptr},
        {"Property name",       "property",       "Property name/key to remove",         "", true, nullptr},
        {"Property value",      "value",          "Not needed: the node removes the property whatever value is sent", "", false, nullptr},
    };

    ParsedParams params;
    auto emit_error = make_emitter(params.json_output);
    int rc = parse_params(config, argc, argv, params, [&](const std::string& msg) { emit_error(msg); });
    if (rc != 0) return rc == -1 ? 0 : rc;
    emit_error = make_emitter(params.json_output);

    if (!init_sodium(emit_error)) return 1;

    try {
        auto setter_kp = derive_zbc_keypair(params.values[0]);
        if (!setter_kp.IsOk()) { return fail(emit_error, exit_code::USAGE, setter_kp.GetError().ToString()); }

        auto recip_result = parse_address(params.values[1]);
        if (!recip_result.IsOk()) { return fail(emit_error, exit_code::USAGE, "Invalid recipient: " + recip_result.GetError().ToString()); }

        std::string property = params.values[2];
        std::string value = params.values[3];

        auto body_bytes = TransactionUtil::GetRemoveAccountDatasetBodyBytes(
            property, value);

        std::string setter_addr = zoobc::crypto::ZoobcAddress::Encode(setter_kp.Value().public_key, "ZBC");

        json extra = {
            {"setter_address", setter_addr},
            {"recipient", recip_result.Value().display},
            {"property", property},
            {"value", value}
        };

        return run_transaction(
            params, config.tx_type,
            setter_kp.Value().public_key,
            recip_result.Value().address,
            body_bytes,
            setter_kp.Value(),
            KeyType::ZBC,
            extra, emit_error,
            "SUCCESS: Remove account dataset transaction submitted!");

    } catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
}
