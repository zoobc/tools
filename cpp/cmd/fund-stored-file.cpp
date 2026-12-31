// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include "tx_common.h"
#include "zoobc/common/constants.h"
using namespace txc;
static void putU64(std::vector<uint8_t>& b, int64_t v){ for(int i=0;i<8;i++){ b.push_back((uint8_t)(v&0xff)); v>>=8; } }

// Add to an active stored file's rent deposit (FundStoredFile, type 296, rule stored_file_topup).
//
// Anyone may fund any active file. The file's rent clock does not move: the amount buys whole periods
// at the end. Nothing added can be taken back; what is left when the deposit runs out goes to the
// longevity node pool. Body = 32-byte file root | 8-byte amount.
int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    ToolConfig config;
    config.name = "ZooBC Fund Stored File Tool";
    config.description = "Add to an active stored file's rent deposit. Body = 32-byte file root | 8-byte amount.";
    config.tx_type = static_cast<uint32_t>(zoobc::TransactionType::FundStoredFile);
    config.has_recipient = false;
    config.params = {
        {"Sender private key","sender_privkey","The funder's private key (64 hex)","",true,nullptr},
        {"File root","file_root","The stored file's 32-byte root (64 hex)","",true,nullptr},
        {"Amount","amount","Atomic ZBC to add (minimum 0.01 ZBC = 1000000)","",true,nullptr},
    };

    ParsedParams params; auto emit_error=make_emitter(params.json_output);
    int rc=parse_params(config,argc,argv,params,[&](const std::string& m){emit_error(m);}); if(rc!=0) return rc==-1?0:rc;
    emit_error=make_emitter(params.json_output); if(!init_sodium(emit_error)) return 1;
    try {
        auto kp=derive_zbc_keypair(params.values[0]); if(!kp.IsOk()){ return fail(emit_error, exit_code::USAGE, kp.GetError().ToString()); }
        const std::string& rh=params.values[1];
        if(rh.size()!=64 || rh.find_first_not_of("0123456789abcdefABCDEF")!=std::string::npos){ return fail(emit_error, exit_code::USAGE, "file root must be 64 hex characters"); }
        std::vector<uint8_t> body;
        for(size_t i=0;i<64;i+=2) body.push_back((uint8_t)std::stoi(rh.substr(i,2),nullptr,16));
        const int64_t amount=whole_param(params.values, 2);
        if(amount<zoobc::constants::STORE_FILE_MIN_DEPOSIT){ return fail(emit_error, exit_code::USAGE, "amount is below the minimum (1000000 = 0.01 ZBC)"); }
        putU64(body,amount);
        std::string sender_addr=zoobc::crypto::ZoobcAddress::Encode(kp.Value().public_key,"ZBC");
        json extra={{"funder_address",sender_addr},{"file_root",rh},{"amount",amount}};
        return run_transaction(params,config.tx_type,kp.Value().public_key,std::vector<uint8_t>{},body,
                               kp.Value(),KeyType::ZBC,extra,emit_error,"SUCCESS: stored file deposit topped up!");
    } catch(const std::exception& e){ return fail(emit_error, last_exit_code() != exit_code::INTERNAL ? last_exit_code() : exit_code::USAGE, e.what()); }
}
