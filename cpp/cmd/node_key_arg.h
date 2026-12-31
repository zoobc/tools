// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// A node's key as the small tools take it (zbc-node-from-key, zbc-node-ip, the storage gate's lying prover): never as the
// argument itself, which the process list and the shell history show. The transaction tools read theirs in node_commands.h.
#ifndef ZOOBC_TOOLS_NODE_KEY_ARG_H
#define ZOOBC_TOOLS_NODE_KEY_ARG_H

#include <cstdlib>
#include <iostream>
#include <string>

#include "zoobc/config/node_config.h"
#include "zoobc/crypto/node_key_text.h"

namespace zbctool {

inline const char* const kNodeKeyArgHelp =
    "  <key>  @<file>  a node key file, or node.conf\n"
    "         -        the key's text from standard input: ed25519:<64 hex digits> or ml-dsa-44:<64 hex digits>\n"
    "         @env     the same text from the environment variable ZBC_NODE_KEY\n";

inline zoobc::Result<zoobc::crypto::NodeSigningKey> read_node_key_arg(const std::string& arg) {
    std::string text;
    if (arg == "-") std::getline(std::cin, text);
    else if (arg == "@env") { const char* e = std::getenv("ZBC_NODE_KEY"); text = e ? e : ""; }
    else if (arg.size() > 1 && arg[0] == '@') return zoobc::config::ConfigParser::LoadNodeKey(arg.substr(1));
    else
        return zoobc::Error{zoobc::ErrorCode::InvalidArgument, "a node's key is never given on the command line, where the process list and the "
                            "shell history show it: give @<file> (a key file or node.conf), - (from standard input) or @env (ZBC_NODE_KEY)"};
    const auto b = text.find_first_not_of(" \t\r"), e = text.find_last_not_of(" \t\r");
    return zoobc::crypto::NodeKeyFromText(b == std::string::npos ? std::string() : text.substr(b, e - b + 1));
}

}  // namespace zbctool
#endif
