// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// A node's URL, as zbc-cli reads it where the answer rests on WHICH machine answers (ARCR70 P1): prove-tx's --api and
// --attested-by, archival-compare's --archivals and --api. One parser, used both to compare the machines and to ask
// them, and one look-up of the name: the request is sent to exactly the address that was compared (the name is kept
// for TLS and the Host header), so a URL cannot be compared as one machine and asked at another, and a name whose DNS
// answer changes between the check and the request is asked at the address checked.
//
// Refused (one line, the caller exits 2): '@', '?', '#', a backslash, whitespace or a control character in the authority
// (or '?', '#', a backslash, whitespace or a control character in the path after it); a scheme other than http/https; an
// empty host; a port that is not 1..65535 in digits; an IPv6 literal without its brackets closed; a host that is nothing
// but 48 or more hex characters (a key in the place of the address: it is never looked up, and never repeated).
#include <arpa/inet.h>
#include <netdb.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <algorithm>
#include <cctype>
#include <cstdio>
#include <functional>
#include <string>
#include <vector>

#include "zoobc/tools/typed_keys.h"

namespace zoobc {
namespace tools {

struct NodeUrl {
    std::string url;          // as given
    bool tls = false;
    std::string host;         // lower case; an IPv6 literal without its brackets
    int port = 80;
    std::string path_prefix;  // e.g. "/faucet"; empty for none
    std::vector<std::string> addresses;   // what the host resolved to (numeric), in the resolver's order
    std::vector<std::string> machines;    // the same, each loopback address written "loopback" (all of loopback is one machine)
    std::string connect_address;          // the address asked: the first resolved, one of `machines`' sources
    bool may_be_a_key = false;            // refused because the host is nothing but hex characters (typed_keys.h)
};

inline bool ParseNodeUrl(const std::string& url, NodeUrl& out, std::string& why) {
    out = NodeUrl{};
    out.url = url;
    std::string rest = url;
    std::string lower = url.substr(0, std::min<size_t>(url.size(), 8));
    std::transform(lower.begin(), lower.end(), lower.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    if (lower.rfind("https://", 0) == 0) { out.tls = true; out.port = 443; rest = url.substr(8); }
    else if (lower.rfind("http://", 0) == 0) { out.port = 80; rest = url.substr(7); }
    else if (url.find("://") != std::string::npos) { why = "the node URL " + url + " is neither http:// nor https://"; return false; }
    const size_t slash = rest.find('/');
    const std::string authority = rest.substr(0, slash);
    std::string path = slash == std::string::npos ? std::string() : rest.substr(slash);
    auto bad = [](unsigned char c) { return c < 0x21 || c == 0x7f || c == '\\'; };
    for (unsigned char c : authority)
        if (bad(c) || c == '@' || c == '?' || c == '#') {
            why = "the node URL " + url + " is refused: its host part holds '@', '?', '#', a backslash, a space or a control character";
            return false;
        }
    for (unsigned char c : path)
        if (bad(c) || c == '?' || c == '#') {
            why = "the node URL " + url + " is refused: its path holds '?', '#', a backslash, a space or a control character";
            return false;
        }
    std::string host, port;
    bool port_given = false;
    if (!authority.empty() && authority[0] == '[') {
        const size_t close = authority.find(']');
        if (close == std::string::npos) { why = "the node URL " + url + " opens an IPv6 address with '[' and does not close it"; return false; }
        host = authority.substr(1, close - 1);
        const std::string after = authority.substr(close + 1);
        if (!after.empty()) {
            if (after[0] != ':') { why = "the node URL " + url + " has something after its IPv6 address that is not a port"; return false; }
            port = after.substr(1);
            port_given = true;
        }
        if (host.find_first_not_of("0123456789abcdefABCDEF:.") != std::string::npos) { why = "the node URL " + url + " has a malformed IPv6 address"; return false; }
    } else {
        const size_t colon = authority.find(':');
        host = authority.substr(0, colon);
        if (colon != std::string::npos) {
            port = authority.substr(colon + 1);
            port_given = true;
            if (port.find(':') != std::string::npos) { why = "the node URL " + url + " has more than one ':' (an IPv6 address goes in brackets)"; return false; }
        }
    }
    if (host.empty()) { why = "the node URL " + url + " names no host"; return false; }
    if (host_may_be_a_key(host)) {
        out.may_be_a_key = true;
        why = "the node URL is refused: it is nothing but " + std::to_string(host.size()) + " hex characters, which names no machine. They are not "
              "repeated: they may be a key given in the wrong place. Nothing was asked of it";
        return false;
    }
    if (port_given) {
        if (port.empty() || port.size() > 5 || port.find_first_not_of("0123456789") != std::string::npos || std::stoi(port) < 1 || std::stoi(port) > 65535) {
            why = "the node URL " + url + " has a port that is not a number from 1 to 65535";
            return false;
        }
        out.port = std::stoi(port);
    }
    std::transform(host.begin(), host.end(), host.begin(), [](unsigned char c) { return static_cast<char>(std::tolower(c)); });
    out.host = host;
    while (!path.empty() && path.back() == '/') path.pop_back();
    out.path_prefix = path;
    return true;
}

// The machine an address is: every loopback address (127.0.0.0/8, ::1, ::ffff:127.x.x.x) is "loopback", and so are the
// unspecified ones (0.0.0.0, ::, ::ffff:0.0.0.0: connecting to them on Linux reaches this machine); a v4-mapped IPv6
// address is its IPv4 address; any other address is itself, in its numeric form.
inline std::string MachineOf(const std::string& address) {
    in_addr v4{};
    if (inet_pton(AF_INET, address.c_str(), &v4) == 1)
        return (ntohl(v4.s_addr) >> 24) == 127 || v4.s_addr == 0 ? "loopback" : address;
    in6_addr v6{};
    if (inet_pton(AF_INET6, address.c_str(), &v6) == 1) {
        if (IN6_IS_ADDR_LOOPBACK(&v6) || IN6_IS_ADDR_UNSPECIFIED(&v6)) return "loopback";
        if (IN6_IS_ADDR_V4MAPPED(&v6)) {
            const unsigned char* b = v6.s6_addr;
            if (b[12] == 127 || (b[12] == 0 && b[13] == 0 && b[14] == 0 && b[15] == 0)) return "loopback";
            char buf[INET_ADDRSTRLEN];
            std::snprintf(buf, sizeof buf, "%u.%u.%u.%u", b[12], b[13], b[14], b[15]);
            return buf;
        }
        char buf[INET6_ADDRSTRLEN];
        if (inet_ntop(AF_INET6, &v6, buf, sizeof buf)) return buf;
    }
    return address;
}

// The system's look-up: every address the name has (numeric, both families), in getaddrinfo's order; empty when none.
inline std::vector<std::string> SystemResolve(const std::string& host) {
    std::vector<std::string> out;
    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* res = nullptr;
    if (getaddrinfo(host.c_str(), nullptr, &hints, &res) != 0 || !res) return out;
    for (addrinfo* p = res; p; p = p->ai_next) {
        char buf[INET6_ADDRSTRLEN] = {0};
        const void* a = p->ai_family == AF_INET ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in*>(p->ai_addr)->sin_addr)
                      : p->ai_family == AF_INET6 ? static_cast<const void*>(&reinterpret_cast<const sockaddr_in6*>(p->ai_addr)->sin6_addr)
                      : nullptr;
        if (a && inet_ntop(p->ai_family, a, buf, sizeof buf) && std::find(out.begin(), out.end(), buf) == out.end()) out.push_back(buf);
    }
    freeaddrinfo(res);
    return out;
}

using Resolver = std::function<std::vector<std::string>(const std::string& host)>;

// Parse, then look the host up ONCE (the resolver is called exactly once); the address to ask is the first one found.
inline bool ReadNodeUrl(const std::string& url, NodeUrl& out, std::string& why, const Resolver& resolve = SystemResolve) {
    if (!ParseNodeUrl(url, out, why)) return false;
    out.addresses = resolve(out.host);
    if (out.addresses.empty()) { why = "the name in " + url + " does not resolve: a node must be a machine"; return false; }
    for (const auto& a : out.addresses) {
        const std::string m = MachineOf(a);
        if (std::find(out.machines.begin(), out.machines.end(), m) == out.machines.end()) out.machines.push_back(m);
    }
    out.connect_address = out.addresses.front();
    return true;
}

}  // namespace tools
}  // namespace zoobc
