// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#include <iostream>
#include <string>

#include <sodium.h>

#include "gen_common.h"
#include "node_key_arg.h"
#include "zoobc/common/no_core_dump.h"
#include "zoobc/tools/typed_keys.h"

// zbc-node-from-key — what a node key shows in public: its type, its typed public key (as a genesis file states it), its key
// hash, the node's name (ZNK_...) and the id a node that registers with it gets. The secret is never printed.
// Shared I/O standard: JSON default, human in a terminal, -v/--json/--help.
int main(int argc, char* argv[]) {
    zoobc::ForbidCoreDumps();
    zoobc::tools::note_typed_and_guard_stderr(argc, argv);
    auto mode = zbctool::parse_mode(argc, argv);
    if (mode.help) {
        std::cerr << "Usage: zbc-node-from-key <key> [-v|--verbose] [--json]\n" << zbctool::kNodeKeyArgHelp
                  << "  Prints the key's type, public key and hash, the node's name (ZNK_...) and its node id; never the secret.\n";
        return 0;
    }
    std::string arg;
    for (int i = 1; i < argc; ++i) {
        const std::string a = argv[i];
        if (zbctool::is_mode_flag(a)) continue;
        if (zbctool::is_option(a)) return zbctool::refuse_option(argv[0], a);
        if (!a.empty()) arg = a;
    }
    if (arg.empty()) { std::cerr << "Error: node key required (run with --help)\n"; return zbctool::kExitUsage; }
    if (sodium_init() < 0) { std::cerr << "Error: libsodium init failed\n"; return 1; }
    auto key = zbctool::read_node_key_arg(arg);
    if (key.IsErr()) { std::cerr << "Error: " << key.GetError().message << "\n"; return zbctool::kExitUsage; }

    const auto& pub = key.Value().PublicKey();
    const std::vector<uint8_t> hash(pub.Hash().begin(), pub.Hash().end());
    char hash_hex[65];
    sodium_bin2hex(hash_hex, sizeof hash_hex, hash.data(), hash.size());
    const std::string type = zoobc::crypto::NodeKeyTypeWord(pub.Type()), typed = zoobc::crypto::NodeKeyPublicText(pub),
                      name = zoobc::crypto::NodeKeyName(pub),
                      id = std::to_string(zoobc::crypto::NodeIdOfKeyHash(hash));
    if (!mode.verbose) {
        std::cout << "{\"node_key_type\":\"" << type << "\",\"typed_key\":\"" << typed << "\",\"node_public_key\":\"" << hash_hex
                  << "\",\"node_address\":\"" << name << "\",\"node_id\":\"" << id << "\"}\n";
        return 0;
    }
    std::cout << "type:       " << type << "\npublic key: " << typed << "\nkey hash:   " << hash_hex << "\nname:       " << name
              << "\nnode id:    " << id << "\n";
    return 0;
}
