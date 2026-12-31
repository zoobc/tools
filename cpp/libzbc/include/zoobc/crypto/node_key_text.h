// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// The written form of a node's key (release 0.7.2). One line, the same in node.conf and in a key file:
//
//   ed25519:<64 hex digits>      ml-dsa-44:<64 hex digits>      the type's word, then the 32 secret bytes
//
// There is no default type. The form of before 0.7.2 (bare digits) is read only where the same file proves the type: see
// NodeKeyFromConfig. No error text here ever repeats what it read: it may be a secret.
#include <string>

#include "zoobc/crypto/node_key.h"

namespace zoobc::crypto {

const char* NodeKeyTypeWord(NodeKeyType type);                      // "ed25519", "ml-dsa-44"
Result<NodeKeyType> ParseNodeKeyTypeWord(const std::string& word);   // exactly one of the two

std::string NodeKeyText(NodeKeyType type, const NodeSecret& secret);
Result<NodeSigningKey> NodeKeyFromText(const std::string& text);

// node.conf's two lines. `public_text` (may be empty) is the typed public key in hex or the ZNK_ name; it must belong to the
// secret. Bare digits are an Ed25519 key when the file shows it, and are refused otherwise:
//   128 digits   the second half is the Ed25519 public key of the first
//    64 digits   `public_text` is the Ed25519 public key of the secret, in hex or as the ZNK_ address of before 0.7.2
Result<NodeSigningKey> NodeKeyFromConfig(const std::string& private_text, const std::string& public_text);

std::string NodeKeyName(const NodePublicKey& key);        // ZNK_..., of the key hash
std::string NodeKeyPublicText(const NodePublicKey& key);  // the typed key in hex, as a genesis file states it

// The proof a registration or a key change carries, as one line the node's owner pastes into the wallet (`zoobc-node
// --node-proof`): "ZBCNODE1:" and the base64 of
//
//   typed key(33 | 1313) ‖ proof ‖ check(4)        proof = message ‖ typed signature (zoobc/transaction/node_ownership.h)
//
// check = the first bytes of SHA3-256 over what stands before it: a line that lost a piece on the way is refused here, not
// on the chain. It holds nothing secret. The signature inside is NOT checked by the reader.
struct NodeProofText {
    NodePublicKey key;
    std::vector<uint8_t> message, signature;   // the body carries message ‖ signature
};
Result<std::string> WriteNodeProofText(const NodePublicKey& key, const std::vector<uint8_t>& proof);
Result<NodeProofText> ReadNodeProofText(const std::string& text);

// The typed account (type(4) ‖ payload) of an address of any chain, as an owner writes it.
Result<std::vector<uint8_t>> AccountOfAddressText(const std::string& address);

}  // namespace zoobc::crypto
