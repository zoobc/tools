// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Announce a registered node as archival (RegisterArchival, tx type 46).
//
// The node must already be in the node registry, and only its OWNER may declare it archival —
// both enforced at admission. node_public_key names the node: its ZNK_ name, key hash or typed key.
#include "tx_common.h"
#include "node_commands.h"
#include "registry_common.h"
using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Registry - Register Archival Node";
    config.description = "Announce a registered node as archival (serves history + the read API): node_key + domain + url.";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::RegisterArchival);
    config.has_recipient = false;
    config.params = {
        {"Owner private key","owner_privkey","the OWNER's private key (64 hex; - reads it from stdin) — the account that pays and owns the record","",true,nullptr},
        {"Node public key","node_public_key","the node's name (ZNK_...), its key hash (64 hex) or its public key with its type, as zoobc-node --show-node-key prints them","",true,nullptr},
        {"Domain","domain","public domain, e.g. archive.example.org","",true,nullptr},
        {"URL","url","public API base URL, e.g. https://archive.example.org","",true,nullptr},
    };
    ParsedParams params; auto emit_error=make_emitter(params.json_output);
    int rc=parse_params(config,argc,argv,params,[&](const std::string& m){emit_error(m);}); if(rc!=0) return rc==-1?0:rc;
    emit_error=make_emitter(params.json_output); if(!init_sodium(emit_error)) return 1;
    try {
        auto kp=derive_zbc_keypair(params.values[0]); if(!kp.IsOk()){ return fail(emit_error, exit_code::USAGE, kp.GetError().ToString()); }
        auto nk=decode_node_name(params.values[1]); if(!nk.IsOk()){ return fail(emit_error, exit_code::USAGE, nk.GetError().ToString()); }
        std::string domain=params.values[2], url=params.values[3];
        if(domain.empty()){ return fail(emit_error, exit_code::USAGE, "domain is required"); }
        if(url.empty()){ return fail(emit_error, exit_code::USAGE, "url is required"); }
        auto body=reg_body(nk.Value(),domain,url);
        json extra={{"node_name",zc::ZoobcAddress::Encode(nk.Value(),"ZNK")},{"node_public_key",bytes_to_hex(nk.Value())},{"domain",domain},{"url",url}};
        return run_transaction(params,config.tx_type,kp.Value().public_key,std::vector<uint8_t>{},body,kp.Value(),KeyType::ZBC,extra,emit_error,"SUCCESS: Archival node announced!");
    } catch(const std::exception& e){ return fail(emit_error, exit_code::USAGE, e.what()); }
}
