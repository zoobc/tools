// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#ifndef ZOOBC_TRANSACTION_MULTISIGNATURE_SERVICE_H
#define ZOOBC_TRANSACTION_MULTISIGNATURE_SERVICE_H

#include <cstdint>
#include <memory>
#include <string>
#include <vector>
#include "zoobc/common/result.h"
#include "zoobc/model/transaction.h"
#include "zoobc/database/database.h"

namespace zoobc {
namespace transaction {

// MultisignatureService handles multisig transaction operations
// Reference: originals/zoobc-core-develop/common/transaction/multiSignature.go
//            originals/zoobc-core-develop/common/transaction/transactionGeneral.go (CheckMultisigComplete)
class MultisignatureService {
public:
    explicit MultisignatureService(std::shared_ptr<database::Database> db);

    // Whether a MultiSignature in the block at `height` may carry an inner transaction of this type: the one list
    // admission (ValidateMempoolDependencies) and the executor (ExecuteMultiSignature) both read. The release
    // authority's four kinds are in it under rule multisig_release_inner.
    static bool MayCarry(TransactionType type, uint32_t height);

    // Rule multisig_release_inner: why a release authority's transaction inside a MultiSignature cannot be used in a block
    // of `height` stamped `block_timestamp`, or "": it is more than RELEASE_INNER_EXPIRY_SECONDS older than the block, or
    // dated later than the block by more than a transaction sent directly may be. The one answer of admission, block
    // validation, the executor and the fork weigher; every other kind has no such end ("").
    static std::string ReleaseInnerTimeProblem(const model::Transaction& inner, int64_t block_timestamp, uint32_t height);
    // The same for the inner transaction a wrapper carries in its own body (not one it only names), which block
    // validation judges without any state; "" when it carries none.
    static std::string CarriedReleaseTimeProblem(const model::Transaction& wrapper, int64_t block_timestamp, uint32_t height);
    ~MultisignatureService() = default;

    // ========================================================================
    // Pending Transaction Management
    // Reference: originals/zoobc-core-develop/common/query/pendingTransactionQuery.go
    // ========================================================================

    // Insert pending transaction (storing unsigned tx bytes with hash)
    Result<void> InsertPendingTransaction(const model::PendingTransaction& pending_tx);

    // Get pending transaction by hash
    Result<model::PendingTransaction> GetPendingTransactionByHash(
        const std::vector<uint8_t>& tx_hash);

    // Get pending transaction by hash and sender
    Result<model::PendingTransaction> GetPendingTransactionByHashAndSender(
        const std::vector<uint8_t>& tx_hash,
        const std::vector<uint8_t>& sender_address);

    // Rule `multisig_no_replay`: does this type-5 body carry an inner transaction that is already
    // settled (any status other than Pending: today Executed)? Checks both keys a body can name —
    // SHA3 of the carried unsigned bytes and the signature info's transaction_hash. Returns the
    // reason, or "" when the body names nothing settled. Shared by admission
    // (ValidateMempoolDependencies refuses) and execution (a paid no-op), so the two cannot drift.
    std::string SettledInnerProblem(const model::MultiSignatureTransactionBody& body);

    // Which inner transaction a type-5 body runs when it completes: the ONE answer admission, block assembly and the
    // executor read. The executor checks completion for `hash`: the hash the signature info names, or, when it names
    // none, the hash of the carried bytes (which it stores first). The inner is then the carried bytes when they hash
    // to `hash`, else the stored Pending record of `hash` as this database has it now. `mismatch` is a body whose
    // carried bytes and named hash differ: it stores one inner and completes another (no wallet builds one).
    struct InnerRun {
        std::vector<uint8_t> hash;            // what the executor checks for completion; empty = nothing
        std::vector<uint8_t> bytes;           // the inner's unsigned bytes; empty = unknown here (not stored yet)
        std::vector<uint8_t> carried_sender;  // the sender of the carried bytes, canonical; empty = none carried
        bool mismatch = false;
    };
    InnerRun InnerTheWrapperRuns(const model::MultiSignatureTransactionBody& body);

    // One transaction per account per block (TX1, call 5): has an inner transaction of the multisig
    // account `sender_address` (as the pending record stores it) been executed at `block_height`? The
    // executed version is written at the height of the block that ran it, and rolls back with it.
    Result<bool> InnerExecutedAt(const std::vector<uint8_t>& sender_address, uint32_t block_height);

    // Update pending transaction status (to Executed)
    Result<void> UpdatePendingTransactionStatus(
        const std::vector<uint8_t>& tx_hash,
        model::PendingTransactionStatus status,
        uint32_t block_height);

    // ========================================================================
    // Pending Signature Management
    // Reference: originals/zoobc-core-develop/common/query/pendingSignatureQuery.go
    // ========================================================================

    // Insert pending signature
    Result<void> InsertPendingSignature(const model::PendingSignature& pending_sig);

    // Get pending signatures by transaction hash
    Result<std::vector<model::PendingSignature>> GetPendingSignaturesByTxHash(
        const std::vector<uint8_t>& tx_hash);

    // Get pending signature by hash and signer
    Result<model::PendingSignature> GetPendingSignatureByHashAndSigner(
        const std::vector<uint8_t>& tx_hash,
        const std::vector<uint8_t>& account_address);

    // ========================================================================
    // MultiSignature Info Management
    // Reference: originals/zoobc-core-develop/common/query/multisignatureInfoQuery.go
    // ========================================================================

    // Insert multisig info with participants
    Result<void> InsertMultisigInfo(const model::MultiSignatureInfo& info, uint32_t block_height);

    // Get multisig info by address (with participants)
    // Note: current_height reserved for future versioning support
    Result<model::MultiSignatureInfo> GetMultisigInfoByAddress(
        const std::vector<uint8_t>& multisig_address,
        [[maybe_unused]] uint32_t current_height);

    // Generate multisig address from participants
    // Hash of sorted participant addresses + nonce + minimum_signatures
    static std::vector<uint8_t> GenerateMultisigAddress(
        const std::vector<std::vector<uint8_t>>& addresses,
        int64_t nonce,
        uint32_t minimum_signatures);

    // What a participant signs from rule multisig_participant_tag: its own digest, never the ordinary
    // transaction digest of the inner bytes (TransactionUtil::SigningDigest), so a participant signature can
    // never be used as the signature of an ordinary transaction, whatever the inner sender is:
    //   SHA3-256("ZBC-MSIG" ‖ genesis_hash(32) ‖ multisig_address(32) ‖ inner unsigned transaction bytes)
    // `multisig_address` is the 32-byte GenerateMultisigAddress result (a ZBC-typed 36-byte form is accepted and
    // its 4-byte type stripped). Fails on a genesis hash or an address of another length.
    static constexpr const char* PARTICIPANT_SIGNING_TAG = "ZBC-MSIG";   // 8 bytes, no terminator
    static Result<std::vector<uint8_t>> ParticipantDigest(const std::vector<uint8_t>& inner_bytes,
                                                          const std::vector<uint8_t>& multisig_address,
                                                          const std::vector<uint8_t>& genesis_hash);
    // The same over the process-wide chain identity (fails when it is not recorded).
    static Result<std::vector<uint8_t>> ParticipantDigest(const std::vector<uint8_t>& inner_bytes,
                                                          const std::vector<uint8_t>& multisig_address);

    // ========================================================================
    // Multisig Completion Check
    // Reference: originals/zoobc-core-develop/common/transaction/transactionGeneral.go
    //            func (tu *Util) CheckMultisigComplete(...)
    // ========================================================================

    // Check if multisig transaction has all required signatures
    // Returns true if ready to execute, false if more signatures needed.
    // From rule eth_signature_canonical_v at `block_height` a stored signature by an Ethereum- or Tron-typed
    // participant counts only in the 27/28 form (a body carrying another form is refused from the same height,
    // so only a row stored below it can be one).
    Result<bool> CheckMultisigComplete(
        const model::MultiSignatureInfo& multisig_info,
        const model::PendingTransaction& pending_tx,
        const std::vector<model::PendingSignature>& signatures,
        uint32_t block_height);

    // Whether fewer signatures are stored for `tx_hash` than the multisig account asks for: then nothing can complete it, and
    // nothing need be read or verified. An error when there is no such account or the database could not say.
    Result<bool> TooFewStored(const std::vector<uint8_t>& tx_hash, const std::vector<uint8_t>& multisig_address);

    // How many participant signatures this process has verified (each once, however often it is counted). For the tests.
    static uint64_t SignaturesVerified();

    // The stored signatures that count toward completing `pending_tx` at `block_height`: the one judgement
    // CheckMultisigComplete counts with and the API's list of proposals reads, so the list never calls a proposal
    // signed or complete when the chain still waits. A signature counts when its signer is a declared participant
    // (the exact address), it is not empty, it verifies over what a participant signs at that height (ParticipantDigest
    // from rule multisig_participant_tag, the ordinary digest of the inner bytes below it) and, from rule
    // eth_signature_canonical_v, an Ethereum- or Tron-typed signer's is in the 27/28 form. Fails when the digest cannot
    // be computed (the chain identity is not recorded): then nothing may be counted.
    static Result<std::vector<model::PendingSignature>> CountedSignatures(
        const model::MultiSignatureInfo& multisig_info,
        const model::PendingTransaction& pending_tx,
        const std::vector<model::PendingSignature>& signatures,
        uint32_t block_height);

    // Collect and return all valid signatures for a pending tx
    Result<std::vector<model::PendingSignature>> CollectSignatures(
        const std::vector<uint8_t>& tx_hash,
        const model::MultiSignatureInfo& multisig_info);

    // ========================================================================
    // Transaction Body Parsing
    // Reference: originals/zoobc-core-develop/common/transaction/multiSignature.go
    // ========================================================================

    // Parse multisig transaction body bytes
    static Result<model::MultiSignatureTransactionBody> ParseBodyBytes(
        const std::vector<uint8_t>& body_bytes);

    // Get multisig transaction body bytes
    static std::vector<uint8_t> GetBodyBytes(
        const model::MultiSignatureTransactionBody& body);

    // Parse unsigned inner transaction bytes (extract transaction without signature)
    static Result<model::Transaction> ParseInnerTransaction(
        const std::vector<uint8_t>& unsigned_tx_bytes);

    // ========================================================================
    // Rollback Support
    // Reference: originals/zoobc-core-develop/common/query/pendingTransactionQuery.go
    // ========================================================================

    // Rollback pending transactions above given height
    Result<void> RollbackPendingTransactions(uint32_t height);

    // Rollback pending signatures above given height
    Result<void> RollbackPendingSignatures(uint32_t height);

    // Rollback multisig info above given height
    Result<void> RollbackMultisigInfo(uint32_t height);

private:
    std::shared_ptr<database::Database> db_;

    // Helper to convert bytes to hex string
    static std::string BytesToHex(const std::vector<uint8_t>& bytes);

    // Helper to convert hex string to bytes
    static std::vector<uint8_t> HexToBytes(const std::string& hex);
};

}  // namespace transaction
}  // namespace zoobc

#endif  // ZOOBC_TRANSACTION_MULTISIGNATURE_SERVICE_H
