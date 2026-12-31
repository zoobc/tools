// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// CONSENSUS. FROZEN. The address readings of two consensus rules, exactly as release 0.6.3 (commit 2a5d1c40) made them,
// copied with every helper they call into src/util/address_text_063.cpp (whose header says why). Only rule
// token_name_not_address (TransactionUtil::HasValidTokenNameShape) and rule bridge_withdrawal_credit (the withdrawal
// destination check of TransactionValidator and bridge_rules::WithdrawalProblem) may call it. The API and the tools read
// addresses with crypto::DecodeAddress, which may change; this never does.
#include <string>

namespace zoobc {
namespace util {
namespace address_text_063 {

// Rule token_name_not_address: true when 0.6.3's crypto::DecodeAddress (no chain hint) reads `name` as an address of any
// account kind.
bool TokenNameReadsAsAddress(const std::string& name);

// Rule bridge_withdrawal_credit: 0.6.3's crypto::BridgeDestinationProblem: "" when a withdrawal to `destination` can be
// paid on `chain` (ethereum/eth/evm/bsc: 0x and 40 hex digits, EIP-55 when in mixed case; bitcoin/btc: a Bitcoin
// address with a valid checksum; solana/sol: base58 of 32 bytes; any other chain: no check), else the sentence why not.
std::string WithdrawalDestinationProblem(const std::string& chain, const std::string& destination);

}  // namespace address_text_063
}  // namespace util
}  // namespace zoobc
