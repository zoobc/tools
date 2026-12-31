// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// What was typed for this run is never repeated when it may be a key: the command line, the text of --json-input and the
// values of the environment a tool reads (not the variables that are themselves for a key). Two limits:
//   - 48 or more hex characters in a row, wherever they stand in what was typed (a key pasted one character short is
//     still a key; an Ethereum address, 40, stays readable);
//   - a whole typed value of 60 to 130 characters that is hex but for one or two of them (a key with a slip, 'O' for
//     '0', or with its 0x).
// A refusal names such a value instead of showing it: whoever runs a tool as a child process logs its error. A hash the
// tool or a node names, and that was not typed, stays as it is.
#include <algorithm>
#include <cctype>
#include <cstddef>
#include <cstdlib>
#include <cstring>
#include <iostream>
#include <mutex>
#include <streambuf>
#include <string>
#include <utility>
#include <vector>

namespace zoobc {
namespace tools {

constexpr size_t kTypedHexRun = 48;

inline std::vector<std::pair<size_t, size_t>> hex_runs(const std::string& s) {   // where each begins, and its length
    std::vector<std::pair<size_t, size_t>> out;
    for (size_t i = 0, start = 0; i <= s.size(); ++i) {
        if (i < s.size() && std::isxdigit(static_cast<unsigned char>(s[i]))) continue;
        if (i - start >= kTypedHexRun) out.emplace_back(start, i - start);
        start = i + 1;
    }
    return out;
}
inline std::string lower_text(std::string t) {
    for (char& c : t) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return t;
}
inline bool hex_but_for_two(const std::string& s) {
    if (s.size() < 60 || s.size() > 130) return false;
    const auto other = std::count_if(s.begin(), s.end(), [](unsigned char c) { return !std::isxdigit(c); });
    return other >= 1 && other <= 2;
}
struct TypedValues { std::vector<std::string> runs, whole, chains; };   // lower case; chains: the runs that ZBC_KNOWN_CHAINS gave
inline TypedValues& typed_values() { static TypedValues t; return t; }

// A typed value with a line break, an ESC or a letter of another alphabet in it reaches a sentence escaped (\x0a) where
// the node's own code or a tool's shown() wrote it: both ways of writing it are known beside the value itself.
inline void note_whole(const std::string& part) {
    if (!hex_but_for_two(part)) return;
    auto& whole = typed_values().whole;
    whole.push_back(lower_text(part));
    for (const bool tab_and_letters_stay : {true, false}) {
        std::string escaped;
        for (const unsigned char c : part) {
            const bool stays = tab_and_letters_stay ? (c >= 0x20 || c == '\t') && c != 0x7f : c >= 0x20 && c <= 0x7e;
            if (stays) { escaped += static_cast<char>(c); continue; }
            static const char* const hex = "0123456789abcdef";
            escaped += "\\x"; escaped += hex[c >> 4]; escaped += hex[c & 15];
        }
        if (escaped != part) whole.push_back(lower_text(escaped));
    }
}
inline void note_typed(const std::string& s) {
    auto& t = typed_values();
    for (const auto& run : hex_runs(s)) t.runs.push_back(lower_text(s.substr(run.first, run.second)));
    // The value as a whole, and each part of it between the marks an option or a JSON text puts around a value.
    note_whole(s);
    if (const size_t name = s.find_first_not_of('-'); name != 0 && name != std::string::npos) note_whole(s.substr(name));   // typed where an option's name stands
    // Once with white space as a mark too, once without: a key pasted as a wrapped line, or with a tab in it, is one part.
    for (const char* marks : {"\"'=:,;/@?&()[]{}<>| \t\r\n", "\"'=:,;/@?&()[]{}<>|"})
        for (size_t i = 0, start = 0; i <= s.size(); ++i) {
            if (i < s.size() && !std::strchr(marks, s[i])) continue;
            if (start > 0 || i < s.size()) note_whole(s.substr(start, i - start));
            start = i + 1;
        }
}
// The command line, and the environment's values the tools read. ZBC_KEY, ZBC_NODE_KEY, ZBC_NEW_NODE_KEY, ZBC_MNEMONIC
// and ZBC_PASSPHRASE are the places FOR a secret: a tool never prints them.
inline void note_typed(int argc, char* const argv[]) {
    for (int i = 1; i < argc; ++i) note_typed(std::string(argv[i]));
    for (const char* name : {"ZBC_API", "ZBC_TIMEOUT", "ZBC_ANNOUNCE_ADDRESSES", "ZBC_KNOWN_CHAINS", "ZOOBC_GENESIS_HASH",
                             "ZBC_GENESIS_EXISTING_CHAIN", "ZOOBC_DATA_DIR", "ZOOBC_RPC_ETH_HASH_CAP", "HOME"})
        if (const char* v = std::getenv(name); v && *v) {
            auto& t = typed_values();
            const size_t before = t.runs.size();
            note_typed(std::string(v));
            if (std::strcmp(name, "ZBC_KNOWN_CHAINS") == 0) t.chains.insert(t.chains.end(), t.runs.begin() + static_cast<std::ptrdiff_t>(before), t.runs.end());
        }
}

// `hash` (64 hex) turned out to be a chain's genesis hash, given in ZBC_KNOWN_CHAINS: the refusal that names the chain says it in
// full. A value that was typed in another place too (a key, on the command line) stays hidden.
inline void known_as_chain(const std::string& hash) {
    auto& t = typed_values();
    const std::string h = lower_text(hash);
    if (std::count(t.runs.begin(), t.runs.end(), h) != std::count(t.chains.begin(), t.chains.end(), h)) return;
    for (auto* v : {&t.runs, &t.chains}) v->erase(std::remove(v->begin(), v->end(), h), v->end());
}

inline std::string without_typed_keys(const std::string& text) {
    const auto& t = typed_values();
    if (t.runs.empty() && t.whole.empty()) return text;
    std::string out = text;
    for (const auto& w : t.whole) {
        std::string low = lower_text(out);
        for (size_t at = low.find(w); at != std::string::npos; at = low.find(w, at)) {
            const std::string named = "<" + std::to_string(w.size()) + " characters, not repeated: they may be a key>";
            out.replace(at, w.size(), named);
            low.replace(at, w.size(), named);
            at += named.size();
        }
    }
    std::string done_text;
    size_t done = 0;
    for (const auto& run : hex_runs(out)) {
        const std::string r = lower_text(out.substr(run.first, run.second));
        if (std::none_of(t.runs.begin(), t.runs.end(),
                         [&](const std::string& typed) { return typed.find(r) != std::string::npos || r.find(typed) != std::string::npos; })) continue;
        done_text += out.substr(done, run.first - done) + "<" + std::to_string(run.second) + " hex characters, not repeated: they may be a key>";
        done = run.first + run.second;
    }
    return done_text + out.substr(done);
}

// A program that prints its refusals in many places (std::cerr << "Error: cannot read " << file) puts this over its
// standard error once, after note_typed: each piece written passes without_typed_keys, so no sentence of the program
// can repeat what was typed, also one written later. A piece is what one << writes (std::cerr flushes after each), so a
// prompt without a line's end still appears at once. Standard output, where a program gives its result, is not touched.
class TypedKeysOffStream : public std::streambuf {
public:
    explicit TypedKeysOffStream(std::ostream& stream) : to_(stream.rdbuf(this)) {}
protected:
    int_type overflow(int_type c) override {
        if (traits_type::eq_int_type(c, traits_type::eof())) return traits_type::not_eof(c);
        std::lock_guard<std::mutex> lock(mutex_);
        held_ += traits_type::to_char_type(c);
        if (held_.back() == '\n') pass();
        return c;
    }
    std::streamsize xsputn(const char* s, std::streamsize n) override {
        std::lock_guard<std::mutex> lock(mutex_);
        held_.append(s, static_cast<size_t>(n));
        if (held_.find('\n') != std::string::npos) pass();
        return n;
    }
    int sync() override {
        std::lock_guard<std::mutex> lock(mutex_);
        pass();
        return to_->pubsync();
    }
private:
    void pass() {
        if (held_.empty()) return;
        const std::string out = without_typed_keys(held_);
        held_.clear();
        to_->sputn(out.data(), static_cast<std::streamsize>(out.size()));
    }
    std::streambuf* to_;
    std::string held_;
    std::mutex mutex_;   // the bridge keeper and the adapter write their log lines from several threads
};
inline void keep_typed_keys_off_stderr() { static TypedKeysOffStream* const guard = new TypedKeysOffStream(std::cerr); (void)guard; }   // never taken away: a thread may write while the program ends
// What the programs with a main() of their own call first.
inline void note_typed_and_guard_stderr(int argc, char* const argv[]) {
    note_typed(argc, argv);
    keep_typed_keys_off_stderr();
}

// An API address that is nothing but hex characters, 48 or more (with or without http://, 0x, a port or a path), names
// no machine: it is a value from another place, and asking it would carry it to a name server.
inline bool host_may_be_a_key(const std::string& host) {
    const size_t from = host.size() >= 2 && host[0] == '0' && (host[1] == 'x' || host[1] == 'X') ? 2 : 0;
    return host.size() - from >= kTypedHexRun &&
           std::all_of(host.begin() + static_cast<std::ptrdiff_t>(from), host.end(), [](unsigned char c) { return std::isxdigit(c) != 0; });
}

}  // namespace tools
}  // namespace zoobc
