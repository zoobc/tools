// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Quantum accounts (release 0.7.3, address type 18; the owner's decisions D277 and D278): an account whose every signature
// is TWO signatures, Ed25519 and ML-DSA-44 (FIPS 204), and both must verify. Whoever breaks one of the two schemes, by a
// quantum computer or by a new attack on lattices, still cannot sign for the account.
//
// Exact bytes:
//   public keys   Ed25519 key(32) ‖ ML-DSA-44 key(1,312)                                                      1,344 bytes
//   address       18 as int32 LE ‖ SHA3-256( "ZBC-ACCOUNT-PQ-V1" ‖ public keys )                                 36 bytes
//   signature     public keys(1,344) ‖ Ed25519 signature(64) ‖ ML-DSA-44 signature(2,420)                     3,828 bytes
//   both sign     the payload (the 32-byte signing digest of a transaction) under the domain "ZBC-ACCOUNT-SIG-V1", in the
//                 form of node_key.h: Ed25519 over domain ‖ 0x00 ‖ payload; ML-DSA-44 over the payload with the domain as
//                 its FIPS 204 context string, deterministically
// The address is a hash, so the keys travel with every signature, as Tezos and Cardano keys do. The domain keeps each half
// from standing for anything else: the Ed25519 half is no signature of the ordinary account (type 0) with the same key.
//
//   written       ZBQ_ and seven groups of eight, as a ZBC_ address, with a checksum over the type as well (slip10.cpp)
//   one secret    32 bytes s, as for every other account: the Ed25519 secret is SHA3-256( "ZBC-ACCOUNT-PQ-V1/ed25519" ‖ s )
//                 and the ML-DSA-44 seed SHA3-256( "ZBC-ACCOUNT-PQ-V1/ml-dsa-44" ‖ s ). Neither gives s or the other back.
//   24 words      account n: s is the SLIP-0010 key at m/44'/883'/n'/18' (the ordinary account n is at m/44'/883'/n')
//
// A signer can make many valid ML-DSA signatures of one message, as it can Ed25519 ones: nothing may be drawn from one.
#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

#include "zoobc/common/result.h"
#include "zoobc/crypto/node_key.h"

namespace zoobc::crypto::quantum_account {

inline constexpr int32_t kAccountType = 18;
inline constexpr size_t kEd25519KeySize = 32;
inline constexpr size_t kMlDsaKeySize = 1312;
inline constexpr size_t kPublicKeysSize = kEd25519KeySize + kMlDsaKeySize;       // 1,344
inline constexpr size_t kEd25519SignatureSize = 64;
inline constexpr size_t kMlDsaSignatureSize = 2420;
inline constexpr size_t kSignatureSize = kPublicKeysSize + kEd25519SignatureSize + kMlDsaSignatureSize;   // 3,828
inline constexpr size_t kAddressSize = 4 + 32;
inline constexpr const char* kTextPrefix = "ZBQ";
inline constexpr SignDomain kDomain{"ZBC-ACCOUNT-SIG-V1"};

// The 36-byte account address of a pair of public keys.
Result<std::vector<uint8_t>> AddressOf(const std::vector<uint8_t>& public_keys);

// The ZBQ_ text of a quantum account's 36-byte address; empty for any other bytes.
std::string AddressText(const std::vector<uint8_t>& account_address);

// CONSENSUS (rule quantum_accounts, TransactionUtil::HasValidTokenNameShape): whether `text` is the ZBQ_ text of a quantum
// account: without '_', '-' and white space, in capitals, "ZBQ" and 56 base32 characters whose checksum holds. A change of
// what this reads changes which tokens a block may issue.
bool ReadsAsAddress(const std::string& text);

// An account's two signing keys. Each half has a secret of its own (Create refuses one for both), so that whoever recovers
// the secret of one half has nothing of the other.
class Key {
public:
    static Result<Key> FromSecret(const NodeSecret& secret);                                    // the account's one secret
    static Result<Key> FromSeed(const std::vector<uint8_t>& bip39_seed, uint32_t account);       // the 24 words' account n
    static Result<Key> Create(const NodeSecret& ed25519, const NodeSecret& ml_dsa);
    const std::vector<uint8_t>& PublicKeys() const { return public_keys_; }
    const std::vector<uint8_t>& Address() const { return address_; }
    Result<std::vector<uint8_t>> Sign(const std::vector<uint8_t>& payload) const;

private:
    Key(NodeSigningKey ed25519, NodeSigningKey ml_dsa, std::vector<uint8_t> public_keys, std::vector<uint8_t> address)
        : ed25519_(std::move(ed25519)), ml_dsa_(std::move(ml_dsa)), public_keys_(std::move(public_keys)), address_(std::move(address)) {}
    NodeSigningKey ed25519_, ml_dsa_;
    std::vector<uint8_t> public_keys_, address_;
};

// true only when the keys hash to the address and BOTH signatures verify. false, or an error InvalidSignature or
// InvalidArgument: the signature is refused. An error Internal ("local fault: ..."): this computer could not judge it,
// which says nothing about the signature.
Result<bool> Verify(const std::vector<uint8_t>& payload, const std::vector<uint8_t>& signature,
                    const std::vector<uint8_t>& account_address);

}  // namespace zoobc::crypto::quantum_account
