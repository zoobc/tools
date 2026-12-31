// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Register a gateway on-chain (RegisterGateway, tx type 36).
//
// Locks the gateway registration stake (refunded on unregister, or if the gateway is auto-pruned
// for missing heartbeats). The gateway_key is the ZBG_ identity captured at install; the prefix is
// display-only, so a 64-hex key works too. Where rule registry_key_proof_of_possession is active the
// gateway key signs the registration: its private key (GATEWAY_KEY in the gateway's identity file) is
// the fifth parameter, which never goes on the command line: ZBC_REGISTERED_KEY, '-' (stdin) or --json-input.
#include "tx_common.h"
#include "registry_common.h"
using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Registry - Register Gateway";
    config.description = "Announce a gateway you run: gateway_key + domain + url, locking the registration stake.";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::RegisterGateway);
    config.has_recipient = false;
    config.params = {
        {"Owner private key","owner_privkey","the OWNER's private key (64 hex; - reads it from stdin) — the account that pays and owns the record","",true,nullptr},
        {"Gateway key","gateway_key","the gateway ZBG_ address or 64-hex key","",true,nullptr},
        {"Domain","domain","public domain, e.g. gw.example.org","",true,nullptr},
        {"URL","url","public API base URL, e.g. https://gw.example.org","",true,nullptr},
        {"Gateway private key","gateway_privkey","the gateway key's private key, which signs the registration (required where rule registry_key_proof_of_possession is active): never on the command line; set ZBC_REGISTERED_KEY (GATEWAY_KEY of the gateway's identity file), pass - to read it from stdin, or give it in --json-input","",false,nullptr},
    };
    ParsedParams params; auto emit_error=make_emitter(params.json_output);
    int rc=parse_params(config,argc,argv,params,[&](const std::string& m){emit_error(m);}); if(rc!=0) return rc==-1?0:rc;
    emit_error=make_emitter(params.json_output); if(!init_sodium(emit_error)) return 1;
    try {
        auto kp=derive_zbc_keypair(params.values[0]); if(!kp.IsOk()){ return fail(emit_error, exit_code::USAGE, kp.GetError().ToString()); }
        auto gk=decode_registry_key(params.values[1]); if(!gk.IsOk()){ return fail(emit_error, exit_code::USAGE, gk.GetError().ToString()); }
        std::string domain=params.values[2], url=params.values[3];
        if(domain.empty()){ return fail(emit_error, exit_code::USAGE, "domain is required"); }
        if(url.empty()){ return fail(emit_error, exit_code::USAGE, "url is required"); }
        auto body=reg_body(gk.Value(),domain,url);
        json extra={{"gateway_key",bytes_to_hex(gk.Value())},{"domain",domain},{"url",url}};
        if(int prc=add_registry_key_proof(params,zoobc::TransactionType::RegisterGateway,kp.Value().public_key,gk.Value(),params.values[4],body,extra,emit_error)) return prc;
        return run_transaction(params,config.tx_type,kp.Value().public_key,std::vector<uint8_t>{},body,kp.Value(),KeyType::ZBC,extra,emit_error,"SUCCESS: Gateway registered!");
    } catch(const std::exception& e){ return fail(emit_error, last_exit_code() != exit_code::INTERNAL ? last_exit_code() : exit_code::USAGE, e.what()); }
}
