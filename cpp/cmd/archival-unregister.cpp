// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Withdraw an archival announcement (UnregisterArchival, tx type 47).
//
// Owner only. The node stays in the node registry; it simply stops advertising archival service.
#include "tx_common.h"
#include "node_commands.h"
#include "registry_common.h"
using namespace txc;

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Registry - Unregister Archival Node";
    config.description = "Withdraw an archival announcement (the node itself stays registered).";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::UnregisterArchival);
    config.has_recipient = false;
    config.params = {
        {"Owner private key","owner_privkey","the OWNER's private key (64 hex; - reads it from stdin) — only the owner may withdraw","",true,nullptr},
        {"Node public key","node_public_key","the node's name (ZNK_...), its key hash (64 hex) or its public key with its type, as zoobc-node --show-node-key prints them","",true,nullptr},
    };
    ParsedParams params; auto emit_error=make_emitter(params.json_output);
    int rc=parse_params(config,argc,argv,params,[&](const std::string& m){emit_error(m);}); if(rc!=0) return rc==-1?0:rc;
    emit_error=make_emitter(params.json_output); if(!init_sodium(emit_error)) return 1;
    try {
        auto kp=derive_zbc_keypair(params.values[0]); if(!kp.IsOk()){ return fail(emit_error, exit_code::USAGE, kp.GetError().ToString()); }
        auto k=decode_node_name(params.values[1]); if(!k.IsOk()){ return fail(emit_error, exit_code::USAGE, k.GetError().ToString()); }
        auto body=unreg_body(k.Value());
        json extra={{"node_name",zc::ZoobcAddress::Encode(k.Value(),"ZNK")},{"node_public_key",bytes_to_hex(k.Value())}};
        return run_transaction(params,config.tx_type,kp.Value().public_key,std::vector<uint8_t>{},body,kp.Value(),KeyType::ZBC,extra,emit_error,"SUCCESS: Archival announcement withdrawn!");
    } catch(const std::exception& e){ return fail(emit_error, exit_code::USAGE, e.what()); }
}
