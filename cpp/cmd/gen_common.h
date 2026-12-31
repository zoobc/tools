// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// Shared output-mode convention for ZooBC OUTPUT-ONLY tools (key/address/account generators).
// Mirrors the tx tools' contract so every tool behaves the same:
//   * default output is JSON (machine-friendly, safe for scripts / command substitution),
//   * when stdout is an interactive terminal (a human is watching) it auto-switches to
//     human-readable, so `zbc-key-gen` in a terminal is readable while `X=$(zbc-key-gen)` is JSON,
//   * -v / --verbose forces human-readable, --json forces JSON, --help / -h prints help.
#include <string>
#include <cstdio>
#include <unistd.h>

#include "zoobc/tools/typed_keys.h"

namespace zbctool {

// The exit codes every tool shares (tools/tx_common.h exit_code, tools/README.md "Exit codes"): 0 ok, 1 internal,
// 2 usage (a missing or malformed argument, an unknown option or command), 3-10 the outcomes of a node or a check.
constexpr int kExitInternal = 1;
constexpr int kExitUsage = 2;

struct Mode {
    bool verbose = false;  // human-readable output (else JSON)
    bool help = false;     // --help / -h was given
};

// Parse the shared -v/--verbose, --json, --help/-h flags. Positional/other args are left for the
// tool to parse itself. stdout-tty auto-selects human output unless --json overrides.
inline Mode parse_mode(int argc, char** argv) {
    Mode m;
    bool force_json = false, force_verbose = false;
    for (int i = 1; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "-h" || a == "--help") m.help = true;
        else if (a == "-v" || a == "--verbose") force_verbose = true;
        else if (a == "--json") force_json = true;
    }
    m.verbose = force_verbose || (!force_json && isatty(fileno(stdout)));
    return m;
}

// True if `a` is one of the shared flags (so a tool can skip them when reading its positionals).
inline bool is_mode_flag(const std::string& a) {
    return a == "-h" || a == "--help" || a == "-v" || a == "--verbose" || a == "--json";
}

// An argument that is an option: it begins with '-' and is more than "-" (which names standard input). A tool never
// acts on an option it does not know: it refuses it with one line and exit 2, before it reads a key, writes a file,
// starts or sends anything (the owner's ruling of 1 Dec 2026, R3-2).
// `tool` may be argv[0]: its last path part names the tool.
inline bool is_option(const std::string& a) { return a.size() > 1 && a[0] == '-'; }
inline std::string tool_name(const char* tool) {
    const std::string t = tool ? tool : "";
    const auto s = t.find_last_of('/');
    return s == std::string::npos ? t : t.substr(s + 1);
}
inline int refuse_option(const char* tool, const std::string& a) {
    const std::string n = tool_name(tool);
    std::fprintf(stderr, "%s: unknown option %s (%s --help)\n", n.c_str(), zoobc::tools::without_typed_keys(a).c_str(), n.c_str());
    return kExitUsage;
}
inline int refuse_missing_value(const char* tool, const std::string& a) {
    const std::string n = tool_name(tool);
    std::fprintf(stderr, "%s: %s needs a value (%s --help)\n", n.c_str(), zoobc::tools::without_typed_keys(a).c_str(), n.c_str());
    return kExitUsage;
}

}  // namespace zbctool
