// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "tx_common.h"
using namespace txc;
static void putU64(std::vector<uint8_t>& b, int64_t v){ for(int i=0;i<8;i++){ b.push_back((uint8_t)(v&0xff)); v>>=8; } }
static void putU16(std::vector<uint8_t>& b, int v){ b.push_back(v&0xff); b.push_back((v>>8)&0xff); }
int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC App — Create";
    config.description = "Open an app: type + stake (token,amount) + seats. (params/opponent omitted for v1.)";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::CreateApp);
    config.has_recipient = false;
    config.params = {
        {"Sender private key","sender_privkey","Sender private key (64 hex)","",true,nullptr},
        {"App type","app_type","1=ttt 3=connect4 6=gomoku","",true,nullptr},
        {"Stake token id","stake_token","token to stake (0=ZBC)","",true,nullptr},
        {"Stake amount","stake_amount","stake (atomic)","",true,nullptr},
        {"Seats","seats","2 for 1-v-1","2",false,nullptr},
        {"Channel","channel","1 = state-channel (off-chain play, on-chain SettleApp); needs seats=2","0",false,nullptr},
    };
    ParsedParams params; auto emit_error=make_emitter(params.json_output);
    int rc=parse_params(config,argc,argv,params,[&](const std::string& m){emit_error(m);}); if(rc!=0) return rc==-1?0:rc;
    emit_error=make_emitter(params.json_output); if(!init_sodium(emit_error)) return 1;
    try {
        auto kp=derive_zbc_keypair(params.values[0]); if(!kp.IsOk()){ return fail(emit_error, exit_code::USAGE, kp.GetError().ToString()); }
        // One byte each on the wire: a larger number would be cut to its low byte (300 became app type 44).
        int gt=static_cast<int>(parse_whole_u64(params.values[1],"app_type",255)); int64_t stok=parse_id_i64(params.values[2],"stake_token"), samt=whole_param(params.values, 3);
        int seats=params.values[4].empty()?2:static_cast<int>(parse_whole_u64(params.values[4],"seats",255));
        int channel=params.values[5].empty()?0:static_cast<int>(parse_whole_u64(params.values[5],"channel",1));
        if(channel==1 && seats!=2){ return fail(emit_error, exit_code::USAGE, "a state channel has two seats (seats 2)"); }
        std::vector<uint8_t> body; body.push_back((uint8_t)gt); putU64(body,stok); putU64(body,samt); body.push_back((uint8_t)seats); putU16(body,0);
        if(channel!=0) body.push_back((uint8_t)channel);  // a single trailing byte after params = the channel flag
        json extra={{"app_type",gt},{"stake_token",stok},{"stake_amount",samt},{"seats",seats},{"channel",channel}};
        return run_transaction(params,config.tx_type,kp.Value().public_key,std::vector<uint8_t>{},body,kp.Value(),KeyType::ZBC,extra,emit_error,"SUCCESS: App created!");
    } catch(const std::exception& e){ return fail(emit_error, last_exit_code() != exit_code::INTERNAL ? last_exit_code() : exit_code::USAGE, e.what()); }
}
