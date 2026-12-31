// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/config/node_config.cpp: only what the tools call, unchanged.
#include "zoobc/config/node_config.h"

#include <algorithm>
#include <arpa/inet.h>
#include <cerrno>
#include <charconv>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <fstream>
#include <iostream>
#include <netinet/in.h>
#include <pwd.h>
#include <set>
#include <sodium.h>
#include <sstream>
#include <sys/stat.h>
#include <type_traits>
#include <unistd.h>

#include "zoobc/crypto/node_key_text.h"

namespace zoobc {

namespace config {

std::string ConfigParser::Trim(const std::string& str) {
    size_t start = str.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return "";

    size_t end = str.find_last_not_of(" \t\r\n");
    return str.substr(start, end - start + 1);
}

std::string ConfigParser::ExpandPath(const std::string& path) {
    if (path.empty() || path[0] != '~') {
        return path;
    }

    const char* home = getenv("HOME");
    if (!home) {
        struct passwd* pw = getpwuid(getuid());
        home = pw ? pw->pw_dir : nullptr;
    }

    if (!home) {
        return path;  // Can't expand, return as-is
    }

    return std::string(home) + path.substr(1);
}

Result<std::map<std::string, std::map<std::string, std::string>>>
ConfigParser::ParseIniFile(const std::string& config_path) {
    std::string expanded_path = ExpandPath(config_path);
    std::ifstream file(expanded_path);

    if (!file.is_open()) {
        return Error(ErrorCode::NotFound, "Config file not found: " + expanded_path);
    }

    std::map<std::string, std::map<std::string, std::string>> config;
    std::string current_section;
    std::string line;
    int line_number = 0;

    while (std::getline(file, line)) {
        line_number++;
        line = Trim(line);

        // Skip empty lines and comments
        if (line.empty() || line[0] == '#' || line[0] == ';') {
            continue;
        }

        // Section header [section]
        if (line[0] == '[' && line.back() == ']') {
            current_section = line.substr(1, line.length() - 2);
            current_section = Trim(current_section);
            config[current_section];   // a repeated header continues its section; it used to empty it
            continue;
        }

        // Key-value pair: key = value
        size_t equals_pos = line.find('=');
        if (equals_pos != std::string::npos) {
            std::string key = Trim(line.substr(0, equals_pos));
            std::string value = Trim(line.substr(equals_pos + 1));

            if (current_section.empty()) {
                return Error{ErrorCode::InvalidArgument,
                           "Config line " + std::to_string(line_number) +
                           " outside of section: " + line};
            }

            config[current_section][key] = value;
        }
    }

    file.close();
    return Result<std::map<std::string, std::map<std::string, std::string>>>(std::move(config));
}

Result<void> ConfigParser::RequirePrivateMode(const std::string& config_path_in) {
    // The file the loader read: "~/" expanded the same way (the default ~/.zoobc/node.conf failed "cannot stat").
    const std::string config_path = ExpandPath(config_path_in);
    struct stat st{};
    if (::stat(config_path.c_str(), &st) != 0) return Error{ErrorCode::NotFound, "cannot stat " + config_path};
    const unsigned mode = st.st_mode & 0777;
    if ((mode & 077) == 0) return Result<void>();
    char buf[8]; std::snprintf(buf, sizeof buf, "%04o", mode);
    // The fleet's nodes were never installed by the installer (binaries are swapped by hand) and the
    // node itself wrote node.conf as root with mode 0644: refusing outright would halt every node at
    // the first 0.5.8 swap. When this process OWNS the file it fixes the
    // mode itself and says so once; it refuses only when it cannot.
    if (st.st_uid == ::geteuid() && ::chmod(config_path.c_str(), 0600) == 0) {
        std::cerr << "[Config] " << config_path << " was mode " << buf << " and holds secret credentials; set to 0600" << std::endl;
        return Result<void>();
    }
    return Error{ErrorCode::InvalidArgument, config_path + " is readable by other users (mode " + buf +
                 ") and holds secret credentials, and this process cannot fix it (not the owner); refusing to start. Fix: chmod 600 " + config_path};
}

Result<crypto::NodeSigningKey> ConfigParser::LoadNodeKey(const std::string& path_in) {
    const std::string path = ExpandPath(path_in);
    auto mode = RequirePrivateMode(path);
    if (mode.IsErr()) return Error{mode.GetError()};
    std::ifstream file(path);
    if (!file) return Error{ErrorCode::NotFound, "cannot read " + path};
    std::vector<std::string> lines;
    for (std::string line; std::getline(file, line);) if (line = Trim(line); !line.empty()) lines.push_back(line);
    const auto in_file = [&](const Error& e) { return Error{ErrorCode::InvalidArgument, path + ": " + e.message}; };
    if (std::any_of(lines.begin(), lines.end(), [](const std::string& l) { return l == "[node]"; })) {
        auto ini = ParseIniFile(path);
        if (ini.IsErr()) return Error{ini.GetError()};
        auto& node = ini.Value()["node"];
        auto field = [&](const char* name, const char* old) { return Trim(node.count(name) ? node[name] : node.count(old) ? node[old] : std::string()); };
        const std::string priv = field("node_private_key", "blocksmith_private_key");
        if (priv.empty()) return Error{ErrorCode::InvalidArgument, path + ": [node] has no node_private_key"};
        auto key = crypto::NodeKeyFromConfig(priv, field("node_public_key", "blocksmith_public_key"));
        if (key.IsErr()) return in_file(key.GetError());
        return key;
    }
    if (lines.size() != 1) return Error{ErrorCode::InvalidArgument, path + ": a node key file holds one line, the key with its type, and nothing else"};
    auto key = crypto::NodeKeyFromText(lines[0]);
    if (key.IsErr()) return in_file(key.GetError());
    return key;
}

}  // namespace config

}  // namespace zoobc
