// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Announce a relay a gateway runs (RegisterRelay, tx type 48).
//
// A relay carries voice/video/data passthrough and belongs to a gateway, so BOTH keys are in the
// body: the relay's own ZBR_ key and the ZBG_ key of the gateway it serves. Where rule
// registry_key_proof_of_possession is active the relay key signs the registration: its private key is the
// sixth parameter, best given on stdin with --json-input.
#include "tx_common.h"
#include "registry_common.h"
using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Registry - Register Relay";
    config.description = "Announce a relay: relay_key + the gateway_key it belongs to + domain + url.";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::RegisterRelay);
    config.has_recipient = false;
    config.params = {
        {"Owner private key","owner_privkey","the OWNER's private key (64 hex; - reads it from stdin) — the account that pays and owns the record","",true,nullptr},
        {"Relay key","relay_key","the relay ZBR_ address or 64-hex key","",true,nullptr},
        {"Gateway key","gateway_key","the ZBG_ address or 64-hex key of the gateway this relay serves","",true,nullptr},
        {"Domain","domain","public domain, e.g. relay.example.org","",true,nullptr},
        {"URL","url","public base URL, e.g. https://relay.example.org","",true,nullptr},
        {"Relay private key","relay_privkey","the relay key's private key, which signs the registration (required where rule registry_key_proof_of_possession is active): never on the command line; set ZBC_REGISTERED_KEY, pass - to read it from stdin, or give it in --json-input","",false,nullptr},
    };
    ParsedParams params; auto emit_error=make_emitter(params.json_output);
    int rc=parse_params(config,argc,argv,params,[&](const std::string& m){emit_error(m);}); if(rc!=0) return rc==-1?0:rc;
    emit_error=make_emitter(params.json_output); if(!init_sodium(emit_error)) return 1;
    try {
        auto kp=derive_zbc_keypair(params.values[0]); if(!kp.IsOk()){ return fail(emit_error, exit_code::USAGE, kp.GetError().ToString()); }
        auto rk=decode_registry_key(params.values[1]); if(!rk.IsOk()){ return fail(emit_error, exit_code::USAGE, rk.GetError().ToString()); }
        auto gk=decode_registry_key(params.values[2]); if(!gk.IsOk()){ return fail(emit_error, exit_code::USAGE, gk.GetError().ToString()); }
        auto gkv=gk.Value();
        std::string domain=params.values[3], url=params.values[4];
        if(domain.empty()){ return fail(emit_error, exit_code::USAGE, "domain is required"); }
        if(url.empty()){ return fail(emit_error, exit_code::USAGE, "url is required"); }
        auto body=reg_body(rk.Value(),domain,url,&gkv);
        json extra={{"relay_key",bytes_to_hex(rk.Value())},{"gateway_key",bytes_to_hex(gkv)},{"domain",domain},{"url",url}};
        if(int prc=add_registry_key_proof(params,zoobc::TransactionType::RegisterRelay,kp.Value().public_key,rk.Value(),params.values[5],body,extra,emit_error)) return prc;
        return run_transaction(params,config.tx_type,kp.Value().public_key,std::vector<uint8_t>{},body,kp.Value(),KeyType::ZBC,extra,emit_error,"SUCCESS: Relay registered!");
    } catch(const std::exception& e){ return fail(emit_error, last_exit_code() != exit_code::INTERNAL ? last_exit_code() : exit_code::USAGE, e.what()); }
}
