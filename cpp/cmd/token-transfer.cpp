// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "tx_common.h"
using namespace txc;
static void putU64(std::vector<uint8_t>& b, int64_t v){ for(int i=0;i<8;i++){ b.push_back((uint8_t)(v&0xff)); v>>=8; } }
int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Token Transfer Tool";
    config.description = "Transfer a held token to a recipient. --eth / --btc: the key is an Ethereum or Bitcoin key and the "
                         "token leaves that key's own account (an Ethereum mirror account, 04000000 + its 20-byte address).";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::TransferToken);
    config.has_recipient = true;
    config.supports_multi_key = true;
    config.params = {
        {"Sender private key","sender_privkey","Sender private key (64 hex)","",true,nullptr},
        {"Recipient address","recipient","Recipient address","",true,nullptr},
        {"Token id","token_id","Token id (decimal int64)","",true,nullptr},
        {"Amount","amount","Amount (atomic)","",true,nullptr},
    };
    ParsedParams params; auto emit_error=make_emitter(params.json_output);
    int rc=parse_params(config,argc,argv,params,[&](const std::string& m){emit_error(m);}); if(rc!=0) return rc==-1?0:rc;
    emit_error=make_emitter(params.json_output); if(!init_sodium(emit_error)) return 1;
    try {
        // The sender as zbc-send takes it: a ZooBC key, or with one of the kind flags (--eth, --btc, --btc-taproot, --sol,
        // --dot, --ada, ...; tools/account_signers.h) that key's own typed account.
        auto keys=derive_sender_keys(params.values[0], params.sender_type); if(!keys.IsOk()){ return fail(emit_error, exit_code::USAGE, keys.GetError().ToString()); }
        const auto sender=keys.Value();
        auto recip=parse_address(params.values[1], params.chain); if(!recip.IsOk()){ return fail(emit_error, exit_code::USAGE, "Invalid recipient: "+recip.GetError().ToString()); }
        int64_t token_id=parse_id_i64(params.values[2],"token_id"); int64_t amount=whole_param(params.values, 3);
        if(amount<=0){ return fail(emit_error, exit_code::USAGE, "amount must be > 0"); }
        std::vector<uint8_t> body; putU64(body,token_id); putU64(body,amount);
        json extra={{"token_id",token_id},{"amount",amount},{"recipient",recip.Value().display},
                    {"sender",sender.formatted},{"sender_type",sender.type_label}};
        if(!recip.Value().note.empty()){ extra["recipient_note"]=recip.Value().note; std::cerr<<recip.Value().note<<std::endl; }
        return run_transaction(params,config.tx_type,sender.keypair.public_key,recip.Value().address,body,sender.keypair,sender.type,extra,emit_error,"SUCCESS: Token transferred!");
    } catch(const std::exception& e){ return fail(emit_error, last_exit_code() != exit_code::INTERNAL ? last_exit_code() : exit_code::USAGE, e.what()); }
}
