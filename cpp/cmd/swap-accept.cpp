// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "tx_common.h"
using namespace txc;
static void putU64(std::vector<uint8_t>& b, int64_t v){ for(int i=0;i<8;i++){ b.push_back((uint8_t)(v&0xff)); v>>=8; } }
int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Swap Offer — accept";
    // Rule swap_accept_terms: the accept carries the offer's terms as the taker saw them (40 bytes); the chain fills it only
    // when the offer still holds exactly those terms. A chain before the rule reads the offer id and ignores the rest.
    config.description = "accept a swap offer by id, at the terms you name (the offer's give and want, as you saw them).";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::AcceptSwapOffer);
    config.has_recipient = false;
    config.params = {
        {"Sender private key","sender_privkey","Sender private key (64 hex)","",true,nullptr},
        {"Offer id","offer_id","the swap offer id (decimal int64)","",true,nullptr},
        {"Give token id","give_token","the token the maker gives, which you receive (0=ZBC)","",true,nullptr},
        {"Give amount","give_amount","what you receive (atomic)","",true,nullptr},
        {"Want token id","want_token","the token the maker wants, which you pay (0=ZBC)","",true,nullptr},
        {"Want amount","want_amount","what you pay (atomic)","",true,nullptr},
    };
    ParsedParams params; auto emit_error=make_emitter(params.json_output);
    int rc=parse_params(config,argc,argv,params,[&](const std::string& m){emit_error(m);}); if(rc!=0) return rc==-1?0:rc;
    emit_error=make_emitter(params.json_output); if(!init_sodium(emit_error)) return 1;
    try {
        auto kp=derive_zbc_keypair(params.values[0]); if(!kp.IsOk()){ return fail(emit_error, exit_code::USAGE, kp.GetError().ToString()); }
        int64_t oid=parse_id_i64(params.values[1],"offer_id");
        int64_t gt=parse_id_i64(params.values[2],"give_token"), ga=whole_param(params.values, 3);
        int64_t wt=parse_id_i64(params.values[4],"want_token"), wa=whole_param(params.values, 5);
        if(ga<=0||wa<=0){ return fail(emit_error, exit_code::USAGE, "amounts must be > 0"); }
        std::vector<uint8_t> body; putU64(body,oid); putU64(body,gt); putU64(body,ga); putU64(body,wt); putU64(body,wa);
        json extra={{"offer_id",oid},{"give_token",gt},{"give_amount",ga},{"want_token",wt},{"want_amount",wa}};
        return run_transaction(params,config.tx_type,kp.Value().public_key,std::vector<uint8_t>{},body,kp.Value(),KeyType::ZBC,extra,emit_error,"SUCCESS: Swap accept submitted!");
    } catch(const std::exception& e){ return fail(emit_error, last_exit_code() != exit_code::INTERNAL ? last_exit_code() : exit_code::USAGE, e.what()); }
}
