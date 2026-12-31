// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/transaction/account_state.cpp: only what the tools call, unchanged.
#include "zoobc/transaction/account_state.h"

#include <algorithm>
#include <atomic>
#include <cctype>
#include <chrono>
#include <iomanip>
#include <limits>
#include <map>
#include <optional>
#include <sstream>

#include "zoobc/common/constants.h"
#include "zoobc/util/transaction_util.h"

namespace zoobc {

namespace transaction {

std::vector<uint8_t> AccountState::CanonicalAccountKey(const std::vector<uint8_t>& account_address) {
    // Rule typed_accounts_only (0.6.0): accounts are typed, one form; a bare key is not typed into one (below the rule a
    // bare key was the ZBC account with that key).
    if (util::TransactionUtil::IsBareLegacyKey(account_address) && !util::TransactionUtil::BareAccountsRefused()) {   // decision 4: a Cardano account keeps its own type
        std::vector<uint8_t> typed;
        typed.reserve(util::TransactionUtil::ACCOUNT_TYPE_SIZE + util::TransactionUtil::PUBLIC_KEY_SIZE);
        util::TransactionUtil::WriteInt32LE(typed, util::TransactionUtil::ACCOUNT_TYPE_ZBC);
        typed.insert(typed.end(), account_address.begin(), account_address.end());
        return typed;
    }
    return account_address;
}

// Exposed as a public static method (see account_state.h) so callers outside this translation
// unit (e.g. transaction_executor.cpp, transaction_validator.cpp) can validate an embedded
// account address (well-formed type prefix + correctly-sized payload) WITHOUT crediting/looking
// up any account — used by ReassignSchedule to validate a new_recipient parsed out of the tx
// body before it's ever written to a trigger row.
Result<void> AccountState::ValidateAccountAddressBytes(const std::vector<uint8_t>& account_address, uint32_t at_height) {
    // Accept multiple account address formats (Go-compatible):
    // - 32 bytes: legacy ZBC public key only (no type prefix)
    // - With type prefix (first 4 bytes, little-endian):
    //   - ZBC: 36 bytes (4 + 32)
    //   - BTC: 24 bytes (4 + 20) or 37 bytes (4 + 33)
    //   - ETH: 24 bytes (4 + 20) or 68 bytes (4 + 64)
    //   - EstoniaEID: 36 bytes (4 + 32)
    //   - Empty: 4 bytes (type only) - used as placeholder in tx bytes, not a valid account key

    if (account_address.empty()) {
        return Error{ErrorCode::InvalidArgument, "Empty account address"};
    }

    if (util::TransactionUtil::IsBareLegacyKey(account_address)) {
        // Rule typed_accounts_only (0.6.0): a bare 32-byte key is a node key, not an account.
        if (util::TransactionUtil::BareAccountsRefused())
            return Error{ErrorCode::InvalidArgument, util::TransactionUtil::kBareAccountRefused};
        return Result<void>();  // Legacy ZBC pubkey-only (decision 4: a Cardano account goes to its own case below)
    }

    if (account_address.size() < util::TransactionUtil::ACCOUNT_TYPE_SIZE) {
        return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
    }

    int32_t account_type = util::TransactionUtil::ExtractAccountType(account_address);

    switch (account_type) {
        case util::TransactionUtil::ACCOUNT_TYPE_ZBC:
        case util::TransactionUtil::ACCOUNT_TYPE_ESTONIA_EID:
            if (account_address.size() != util::TransactionUtil::ZBC_ACCOUNT_ADDRESS_SIZE) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_BTC:
        case util::TransactionUtil::ACCOUNT_TYPE_BTC_P2PKH:
        case util::TransactionUtil::ACCOUNT_TYPE_BTC_P2WPKH:
            // Pubkey-hash based BTC accounts support compact (hash160/program) and optional full pubkey forms.
            if (account_address.size() != util::TransactionUtil::BTC20_ACCOUNT_ADDRESS_SIZE &&
                account_address.size() != util::TransactionUtil::ACCOUNT_TYPE_SIZE + 33 &&
                account_address.size() != util::TransactionUtil::ACCOUNT_TYPE_SIZE + 65) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_BTC_P2SH:
            // Script-hash accounts are compact-only.
            if (account_address.size() != util::TransactionUtil::BTC20_ACCOUNT_ADDRESS_SIZE) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_BTC_P2WSH:
        case util::TransactionUtil::ACCOUNT_TYPE_BTC_P2TR:
            // 32-byte witness program accounts are compact-only.
            if (account_address.size() != util::TransactionUtil::BTC32_ACCOUNT_ADDRESS_SIZE) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_ETH:
            if (account_address.size() != util::TransactionUtil::ETH_ACCOUNT_ADDRESS_SIZE &&
                account_address.size() != util::TransactionUtil::ACCOUNT_TYPE_SIZE + 64) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_DATASET:
            // Fundable DataSet object address (ROADMAP §C): 4-byte type + 32-byte
            // creating-tx-hash payload. Holds a ZBC balance (receives SendZBC) but
            // never signs — spent via storage-financing/return, not a recipient signature.
            if (account_address.size() != util::TransactionUtil::ZBC_ACCOUNT_ADDRESS_SIZE) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_SOLANA:
            // Mirrored Solana account (docs/MULTICHAIN_ACCOUNTS.md): 4-byte type + 32-byte
            // ed25519 pubkey. Holds a balance / wrapper token (receives transfers); spends via
            // ed25519 (same scheme as ZBC). Required so bridge deposits can credit the address.
            if (account_address.size() != util::TransactionUtil::ZBC_ACCOUNT_ADDRESS_SIZE) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_POLKADOT:
            // Mirrored Polkadot account: 4-byte type + 32-byte AccountId (SS58-displayed). Receives
            // transfers now so bridge deposits credit the address; SPEND needs the sr25519 verifier.
            if (account_address.size() != util::TransactionUtil::ZBC_ACCOUNT_ADDRESS_SIZE) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_CARDANO:  // ZADA — real Cardano enterprise address
            // 4-byte type + 28-byte blake2b-224 key hash, exactly what addr1… encodes on Cardano. The
            // ed25519 key rides in the signature (VerifyCardanoSignature), as for Tezos.
            if (account_address.size() != util::TransactionUtil::ACCOUNT_TYPE_SIZE + util::TransactionUtil::CARDANO_KEYHASH_SIZE) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_TEZOS:    // ZXTZ — tz1
            // 4-byte type + 20-byte blake2b-160 key hash, matching a real tz1:
            // base58check(0x06a19f || blake2b160(pubkey)). NOT the 32-byte pubkey — that encoding
            // was never a valid Tezos address and no Tezos wallet would send to it.
            if (account_address.size() != util::TransactionUtil::BTC20_ACCOUNT_ADDRESS_SIZE) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_TRON:  // ZTRX — secp256k1 + Keccak address (verifies like ETH)
            if (account_address.size() != util::TransactionUtil::ETH_ACCOUNT_ADDRESS_SIZE &&
                account_address.size() != util::TransactionUtil::ACCOUNT_TYPE_SIZE + 64) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_RIPPLE:  // ZXRP — secp256k1 + HASH160 address (verifies like BTC)
            if (account_address.size() != util::TransactionUtil::BTC20_ACCOUNT_ADDRESS_SIZE) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_QUANTUM:   // rule quantum_accounts: below it, an unknown type (the default below)
            if (!util::TransactionUtil::QuantumAccountsActive(at_height))
                return Error{ErrorCode::InvalidArgument, "Invalid account address type"};
            if (account_address.size() != util::TransactionUtil::ZBC_ACCOUNT_ADDRESS_SIZE) {
                return Error{ErrorCode::InvalidArgument, "Invalid account address size"};
            }
            return Result<void>();
        case util::TransactionUtil::ACCOUNT_TYPE_EMPTY:
            // Empty account address is a tx-bytes placeholder; it should never be used as a balance key.
            return Error{ErrorCode::InvalidArgument, "Invalid account address type"};
        default:
            return Error{ErrorCode::InvalidArgument, "Invalid account address type"};
    }
}

}  // namespace transaction

}  // namespace zoobc
