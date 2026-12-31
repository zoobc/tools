// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include <iostream>
#include <iomanip>
#include <sstream>
#include <vector>
#include <string>
#include <cstring>
#include <fstream>
#include <sodium.h>
#include "zoobc/crypto/signature.h"
#include "zoobc/crypto/hash.h"
#include "zoobc/crypto/node_key.h"
#include "zoobc/crypto/slip10.h"
#include "gen_common.h"
#include "zoobc/common/no_core_dump.h"
#include "zoobc/tools/typed_keys.h"

// zbc-node-gen — generate a ZooBC node key and every role address of its secret.
//
// A node key has a TYPE (0.7.2): ed25519 (the default here, every node starts on it) or ml-dsa-44. A genesis file's nodes[]
// states the TYPED key (hex of type(1) and key); every other place names the node by its KEY HASH, whose text is ZNK_.
//
// STANDARD (shared by the ZooBC CLI tools): default is JSON; -v / --verbose for a person.
//   [{"index":1,"key_type","public_key"(hex, without the type),"typed_public_key"(genesis nodes[]),"key_hash"(hex),
//     "address"(ZNK_, the key hash: initial_blocksmiths[], archival_nodes[]),"private_key"(64 hex, the 32 secret bytes),
//     "account_address"(ZBC),"relay_key"(ZBR),"gateway_key"(ZBG)}]
// The line of node.conf is node_private_key = <key_type>:<private_key>. account_address, relay_key and gateway_key are the
// Ed25519 key of the same 32 secret bytes, whatever the node key's type: accounts, relays and gateways are Ed25519.
//
// --key-file <file>, or - for standard input, prints them for an EXISTING key text (<type>:<64 hex>); --from-privkey <hex>
// for a bare 32-byte secret of --type.

namespace {

std::string to_hex(const std::vector<uint8_t>& data) {
    std::stringstream ss;
    for (uint8_t b : data) ss << std::hex << std::setw(2) << std::setfill('0') << static_cast<int>(b);
    return ss.str();
}

std::vector<uint8_t> hex_to_bytes(const std::string& hex) {
    if (hex.size() % 2 != 0) return {};
    auto val = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::vector<uint8_t> out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i + 1 < hex.size(); i += 2) {
        int hi = val(hex[i]), lo = val(hex[i + 1]);
        if (hi < 0 || lo < 0) return {};
        out.push_back(static_cast<uint8_t>((hi << 4) | lo));
    }
    return out;
}

struct RoleKeys {
    std::string key_type, public_key, typed, key_hash, private_key, node, account, relay, gateway;
    bool ok = false;
};

// The type a word names (the words of a key text, node_private_key); false for any other word.
bool type_of(const std::string& word, zoobc::crypto::NodeKeyType& type) {
    if (word == "ed25519") { type = zoobc::crypto::NodeKeyType::Ed25519; return true; }
    if (word == "ml-dsa-44") { type = zoobc::crypto::NodeKeyType::MlDsa44; return true; }
    return false;
}

RoleKeys build_from_seed(const std::vector<uint8_t>& seed, zoobc::crypto::NodeKeyType type) {
    RoleKeys k;
    if (seed.size() != 32) return k;
    std::vector<uint8_t> pk(crypto_sign_ed25519_PUBLICKEYBYTES);
    std::vector<uint8_t> sk(crypto_sign_ed25519_SECRETKEYBYTES);
    if (crypto_sign_ed25519_seed_keypair(pk.data(), sk.data(), seed.data()) != 0) return k;
    auto secret = zoobc::crypto::NodeSecret::FromBytes(seed.data(), seed.size());
    if (!secret.IsOk()) return k;
    auto key = zoobc::crypto::NodeSigningKey::Create(type, secret.Value());
    if (!key.IsOk()) return k;
    const zoobc::crypto::NodePublicKey& pub = key.Value().PublicKey();
    const std::vector<uint8_t> hash(pub.Hash().begin(), pub.Hash().end());
    k.key_type    = type == zoobc::crypto::NodeKeyType::Ed25519 ? "ed25519" : "ml-dsa-44";
    k.public_key  = to_hex(pub.Key());
    k.typed       = to_hex(pub.Typed());
    k.key_hash    = to_hex(hash);
    k.private_key = to_hex(seed);
    k.node    = zoobc::crypto::ZoobcAddress::Encode(hash, "ZNK");
    k.account = zoobc::crypto::ZoobcAddress::Encode(pk, "ZBC");
    k.relay   = zoobc::crypto::ZoobcAddress::Encode(pk, "ZBR");
    k.gateway = zoobc::crypto::ZoobcAddress::Encode(pk, "ZBG");
    k.ok = !(k.node.empty() || k.account.empty() || k.relay.empty() || k.gateway.empty());
    return k;
}

}  // namespace

int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    zoobc::tools::note_typed_and_guard_stderr(argc, argv);
    int num_keys = 1;
    std::string from_priv, key_file;
    auto type = zoobc::crypto::NodeKeyType::Ed25519;
    bool type_given = false;
    auto mode = zbctool::parse_mode(argc, argv);   // shared: JSON default, human in a terminal, -v/--json
    const bool verbose = mode.verbose;

    if (mode.help) {
        std::cerr << "Usage: zbc-node-gen [count] [-v|--verbose] [--json] [--type ed25519|ml-dsa-44]\n"
                  << "                    [--key-file <file or ->] [--from-privkey <hex>]\n"
                  << "  Generates a ZooBC node key and every role address of its secret:\n"
                  << "    typed public key (a genesis file's nodes[]), node name (ZNK, the key hash),\n"
                  << "    account/owner (ZBC), relay (ZBR), gateway (ZBG).\n"
                  << "  --type: the node key's type (default ed25519).\n"
                  << "  Default output JSON; human-readable in a terminal. count: 1..100 (default 1).\n"
                  << "  --key-file <file>: the same for an EXISTING key text, <type>:<64 hex>; - reads it from standard input.\n"
                  << "  --from-privkey <hex>: the same for an EXISTING 32-byte secret of --type.\n";
        return 0;
    }
    for (int a = 1; a < argc; a++) {
        std::string arg = argv[a];
        if (zbctool::is_mode_flag(arg)) continue;
        if (arg == "--from-privkey" || arg == "-k") {
            if (a + 1 >= argc) { std::cerr << "Error: " << arg << " needs a 64-hex private key\n"; return zbctool::kExitUsage; }
            from_priv = argv[++a]; continue;
        }
        if (arg == "--type" || arg == "--key-file") {
            if (a + 1 >= argc) return zbctool::refuse_missing_value(argv[0], arg);
            const std::string v = argv[++a];
            if (arg == "--key-file") { key_file = v; continue; }
            if (!type_of(v, type)) { std::cerr << "Error: --type is ed25519 or ml-dsa-44\n"; return zbctool::kExitUsage; }
            type_given = true; continue;
        }
        if (zbctool::is_option(arg)) return zbctool::refuse_option(argv[0], arg);
        int n = std::atoi(arg.c_str());
        if (n >= 1 && n <= 100) { num_keys = n; }
        else { std::cerr << "Error: count must be between 1 and 100\n"; return zbctool::kExitUsage; }
    }

    if (sodium_init() < 0) { std::cerr << "Error: libsodium init failed\n"; return 1; }

    if (!key_file.empty()) {
        if (!from_priv.empty() || type_given) { std::cerr << "Error: --key-file goes without --from-privkey and --type: the key text says its type\n"; return zbctool::kExitUsage; }
        std::string text;
        if (key_file == "-") std::getline(std::cin, text);
        else { std::ifstream in(key_file); if (!in) { std::cerr << "Error: cannot read the key file\n"; return zbctool::kExitUsage; } std::getline(in, text); }
        while (!text.empty() && (text.back() == '\r' || text.back() == ' ')) text.pop_back();
        const auto colon = text.find(':');
        if (colon == std::string::npos || !type_of(text.substr(0, colon), type) || text.size() - colon - 1 != 64) {
            std::cerr << "Error: not a node key text: ed25519: or ml-dsa-44:, then 64 hex digits, on one line\n";
            return zbctool::kExitUsage;
        }
        from_priv = text.substr(colon + 1);
    }

    // Build everything BEFORE emitting, so an error can't leave half a JSON document.
    std::vector<RoleKeys> keys;
    if (!from_priv.empty()) {
        auto seed = hex_to_bytes(from_priv);
        if (seed.size() != 32) { std::cerr << "Error: the private key must be 32 bytes (64 hex chars)\n"; return zbctool::kExitUsage; }
        auto k = build_from_seed(seed, type);
        if (!k.ok) { std::cerr << "Error: could not derive addresses from the given key\n"; return 1; }
        keys.push_back(k);
    } else {
        for (int i = 0; i < num_keys; i++) {
            auto result = zoobc::crypto::Signature::GenerateKeyPair();
            if (!result.IsOk()) { std::cerr << "Error generating keypair: " << result.GetError().ToString() << "\n"; return 1; }
            auto kp = result.Value();
            std::vector<uint8_t> seed(kp.private_key.begin(), kp.private_key.begin() + 32);
            auto k = build_from_seed(seed, type);
            if (!k.ok) { std::cerr << "Error: address encoding failed\n"; return 1; }
            keys.push_back(k);
        }
    }

    if (!verbose) {
        std::cout << "[";
        for (size_t i = 0; i < keys.size(); i++) {
            const auto& k = keys[i];
            std::cout << (i ? "," : "")
                      << "{\"index\":" << (i + 1)
                      << ",\"key_type\":\"" << k.key_type << "\""
                      << ",\"public_key\":\"" << k.public_key << "\""
                      << ",\"typed_public_key\":\"" << k.typed << "\""
                      << ",\"key_hash\":\"" << k.key_hash << "\""
                      << ",\"private_key\":\"" << k.private_key << "\""
                      << ",\"address\":\"" << k.node << "\""
                      << ",\"account_address\":\"" << k.account << "\""
                      << ",\"relay_key\":\"" << k.relay << "\""
                      << ",\"gateway_key\":\"" << k.gateway << "\"}";
        }
        std::cout << "]\n";
        return 0;
    }

    // Human-readable (-v).
    std::cout << "ZooBC Node / Role Address Generator\n";
    std::cout << "===================================\n\n";
    for (size_t i = 0; i < keys.size(); i++) {
        const auto& k = keys[i];
        if (keys.size() > 1) std::cout << "Key " << (i + 1) << ":\n";
        std::cout << "Key type:          " << k.key_type << "\n";
        std::cout << "Typed public key:  " << k.typed << "\n";
        std::cout << "Node (ZNK):        " << k.node << "\n";
        std::cout << "Account (ZBC):     " << k.account << "\n";
        std::cout << "Relay (ZBR):       " << k.relay << "\n";
        std::cout << "Gateway (ZBG):     " << k.gateway << "\n";
        std::cout << "Private Key (hex): " << k.private_key << "\n";
        if (keys.size() > 1) std::cout << "\n";
    }
    std::cout << "\nNOTES:\n"
              << "  - genesis nodes[].node_public_key takes the typed public key; initial_blocksmiths[] and\n"
              << "    archival_nodes[] take the node's name (ZNK, its key hash).\n"
              << "  - node.conf: node_private_key = <key type>:<private key>\n"
              << "  - account / relay / gateway are the Ed25519 key of the same secret.\n"
              << "  - Keep the private key SECRET. Each machine needs a unique keypair.\n";
    return 0;
}
