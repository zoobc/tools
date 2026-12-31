// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// CONSENSUS. FROZEN. The address reading of rule token_name_not_tron_ss58_address (bundle 700), in
// src/util/address_text_070.cpp with every helper it calls. Only TransactionUtil::HasValidTokenNameShape may call it. The
// API and the tools read addresses with crypto::DecodeAddress, which may change; this never does.
#include <string>

namespace zoobc {
namespace util {
namespace address_text_070 {

// True when `name` is a Tron address (begins 'T', 34 characters, base58check of 21 bytes beginning 0x41) or an SS58
// address (base58 of 35 bytes: a one-byte network prefix 0 to 63 or 128 to 191 (bit 0x40 clear, as 0.6.3 reads it; SPD70
// F-1), a 32-byte account, the first 2 bytes of
// blake2b-512("SS58PRE" || prefix || account)), whatever its first letters. Release 0.6.3's reading
// (address_text_063::TokenNameReadsAsAddress) reads both forms only when the text does not begin like a Bitcoin bech32
// ("bc1", "tb1", "bcrt1" in any case), Cardano ("addr1", "ADDR1") or Tezos ("tz1") address; this reads them always.
bool TronOrSs58Address(const std::string& name);

}  // namespace address_text_070
}  // namespace util
}  // namespace zoobc
