// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "tx_common.h"
using namespace txc;

static void putU64(std::vector<uint8_t>& b, int64_t v){ for(int i=0;i<8;i++){ b.push_back((uint8_t)(v&0xff)); v>>=8; } }

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Issue Token Tool";
    config.description = "Issue a native token (colored coin) backed by ZBC.";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::IssueToken);
    config.has_recipient = false;
    config.params = {
        {"Sender private key", "sender_privkey", "Issuer private key (64 hex)", "", true, nullptr},
        {"Symbol",   "symbol",   "Token symbol (e.g. GOLD)",                       "", true,  nullptr},
        {"Name",     "name",     "Token name",                                     "", true,  nullptr},
        {"Decimals", "decimals", "Decimals 0-8",                                   "", true,  nullptr},
        {"Supply",   "supply",   "Total supply (atomic, token's smallest unit)",   "", true,  nullptr},
        {"Backing",  "backing",  "ZBC backing locked (atomic; 0 = unbacked)",      "", true,  nullptr},
        {"Flags",    "flags",    "bit0 redeemable, bit1 mintable, bit3 unbacked",  "1", false, nullptr},
    };

    ParsedParams params; auto emit_error = make_emitter(params.json_output);
    int rc = parse_params(config, argc, argv, params, [&](const std::string& m){ emit_error(m); });
    if (rc != 0) return rc == -1 ? 0 : rc;
    emit_error = make_emitter(params.json_output);
    if (!init_sodium(emit_error)) return 1;

    try {
        auto kp = derive_zbc_keypair(params.values[0]);
        if (!kp.IsOk()) { return fail(emit_error, exit_code::USAGE, kp.GetError().ToString()); }
        std::string sym = params.values[1], name = params.values[2];
        int decimals = static_cast<int>(parse_whole_u64(params.values[3], "decimals", 255));
        int64_t supply = whole_param(params.values, 4);
        int64_t backing = whole_param(params.values, 5);
        int flags = (params.values.size() > 6 && !params.values[6].empty()) ? static_cast<int>(parse_whole_u64(params.values[6], "flags", 255)) : 1;
        if (decimals < 0 || decimals > 8) { return fail(emit_error, exit_code::USAGE, "decimals must be 0-8"); }
        if (supply <= 0) { return fail(emit_error, exit_code::USAGE, "supply must be > 0"); }

        std::vector<uint8_t> body;
        body.push_back((uint8_t)decimals); body.push_back((uint8_t)flags);
        putU64(body, supply); putU64(body, backing);
        put_bytes16(body, sym, "symbol"); put_bytes16(body, name, "name");

        std::string sender_addr = zoobc::crypto::ZoobcAddress::Encode(kp.Value().public_key, "ZBC");
        json extra = {{"sender_address", sender_addr}, {"symbol", sym}, {"supply", supply},
                      {"backing", backing}, {"decimals", decimals}, {"flags", flags}};
        return run_transaction(params, config.tx_type, kp.Value().public_key, std::vector<uint8_t>{},
                               body, kp.Value(), KeyType::ZBC, extra, emit_error, "SUCCESS: Token issued!");
    } catch (const std::exception& e) { return fail(emit_error, exit_code::USAGE, e.what()); }
}
