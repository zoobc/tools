// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "tx_common.h"
using namespace txc;
static void putU32(std::vector<uint8_t>& b, uint32_t v){ for(int i=0;i<4;i++){ b.push_back((uint8_t)(v&0xff)); v>>=8; } }
// Delete an on-chain DFS file from the command line. Body = u32 path_len | path.
// Each account that paid into the file's ZBS_ deposit address, the owner included, gets its own unused
// part back (owner decision FP12; the oldest money counts as used first), and only money that reached the
// address with no payer named goes to the longevity node pool (GET /api/v1/dataset-address/<hash> shows
// who gets what); from
// rule dfs_moved_state a delete of a file that is already gone is a fee-only no-op, and block
// assembly takes one DFS operation per file per block, so several deletes of one path can no
// longer share a candidate (TestNet stall 2026-09-26).
int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC DFS Delete File Tool";
    config.description = "Delete an on-chain file. Body = u32 path_len | path.";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::DFSDeleteFile);
    config.has_recipient = false;
    config.params = {
        {"Sender private key","sender_privkey","Owner's private key (64 hex)","",true,nullptr},
        {"Path","path","Absolute DFS path, e.g. /docs/readme.txt","",true,nullptr},
    };
    ParsedParams params; auto emit_error=make_emitter(params.json_output);
    int rc=parse_params(config,argc,argv,params,[&](const std::string& m){emit_error(m);}); if(rc!=0) return rc==-1?0:rc;
    emit_error=make_emitter(params.json_output); if(!init_sodium(emit_error)) return 1;
    try {
        auto kp=derive_zbc_keypair(params.values[0]); if(!kp.IsOk()){ return fail(emit_error, exit_code::USAGE, kp.GetError().ToString()); }
        const std::string& path=params.values[1];
        if(path.empty()||path[0]!='/'){ return fail(emit_error, exit_code::USAGE, "path must start with /"); }
        std::vector<uint8_t> body;
        putU32(body,(uint32_t)path.size()); body.insert(body.end(),path.begin(),path.end());
        std::string sender_addr=zoobc::crypto::ZoobcAddress::Encode(kp.Value().public_key,"ZBC");
        json extra={{"owner_address",sender_addr},{"path",path},{"body_bytes",body.size()}};
        return run_transaction(params,config.tx_type,kp.Value().public_key,std::vector<uint8_t>{},body,
                               kp.Value(),KeyType::ZBC,extra,emit_error,"SUCCESS: file deleted!");
    } catch(const std::exception& e){ return fail(emit_error, exit_code::USAGE, e.what()); }
}
