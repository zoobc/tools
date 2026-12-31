// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#ifndef ZOOBC_TRANSACTION_ACCOUNT_SIGNATURE_H
#define ZOOBC_TRANSACTION_ACCOUNT_SIGNATURE_H
// Whether an account's signature counts in the block at `at_height`: the one question, asked wherever the protocol takes
// the signature of an account (a transaction's sender, a multi-signature participant, an escrow's co-signer, a group's
// consent, the fork weigher's owner check).
//
// Rule quantum_accounts (0.7.3): below its height an account of type 18 is of an unknown type, and its signature is refused
// with the words crypto::Signature::VerifySignature has for one, as on a 0.7.2 node.
//
// true: it verifies. false or an error that is an answer: it does not. An error IsLocalFault: this computer could not judge
// (OpenSSL had no memory, say); a caller passes it on and never takes it for "does not verify".
#include <cstdint>
#include <vector>

#include "zoobc/common/result.h"
#include "zoobc/crypto/signature.h"
#include "zoobc/util/transaction_util.h"

namespace zoobc {
namespace transaction {

inline Result<bool> VerifyAccountSignature(const std::vector<uint8_t>& payload, const std::vector<uint8_t>& signature,
                                           const std::vector<uint8_t>& account_address, uint32_t at_height) {
    using TU = util::TransactionUtil;
    if (account_address.size() >= TU::ACCOUNT_TYPE_SIZE && TU::ReadInt32LE(account_address.data()) == TU::ACCOUNT_TYPE_QUANTUM &&
        !TU::QuantumAccountsActive(at_height))
        return Error{ErrorCode::InvalidArgument, crypto::Signature::kNoVerifierForType};
    return crypto::Signature::VerifySignature(payload, signature, account_address);
}

}  // namespace transaction
}  // namespace zoobc

#endif  // ZOOBC_TRANSACTION_ACCOUNT_SIGNATURE_H
