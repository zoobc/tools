// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// Taken from the ZooBC node's src/transaction/outside_source.cpp: only what the tools call, unchanged.
#include "zoobc/transaction/outside_source.h"

#include <limits>

#include "zoobc/common/constants.h"

namespace zoobc {

namespace transaction {

namespace outside_source {

namespace {

uint64_t rdLE(const std::vector<uint8_t>& b, size_t at, int n) {
    uint64_t v = 0;
    for (int i = 0; i < n; ++i) v |= static_cast<uint64_t>(b[at + i]) << (8 * i);
    return v;
}

void wrLE(std::vector<uint8_t>& b, uint64_t v, int n) {
    for (int i = 0; i < n; ++i) b.push_back(static_cast<uint8_t>(v >> (8 * i)));
}

Error refused(const std::string& why) { return Error{ErrorCode::ValidationError, "DeclareSource: " + why}; }

bool printable(const std::string& s) {
    for (unsigned char c : s)
        if (c < 0x20 || c > 0x7e) return false;
    return true;
}

bool digit(char c) { return c >= '0' && c <= '9'; }

bool allDigits(const std::string& s) {
    if (s.empty()) return false;
    for (char c : s)
        if (!digit(c)) return false;
    return true;
}

}  // namespace

std::string HostOf(const std::string& url) {
    static const std::string scheme = "https://";
    if (url.size() > kMaxUrlBytes || url.compare(0, scheme.size(), scheme) != 0) return "";
    const size_t slash = url.find('/', scheme.size());
    const std::string host = url.substr(scheme.size(), slash == std::string::npos ? std::string::npos : slash - scheme.size());
    if (host.empty() || host.size() > 253) return "";
    // Labels of lower-case letters, digits and '-', 1-63 each, not starting or ending with '-'; at least two; the last not
    // all digits (no IPv4 address); no ':' (no port, no IPv6) and no '@' (no user part) fall out of the letters allowed.
    size_t labels = 0, start = 0;
    std::string last;
    while (start <= host.size()) {
        const size_t dot = host.find('.', start);
        const std::string label = host.substr(start, dot == std::string::npos ? std::string::npos : dot - start);
        if (label.empty() || label.size() > 63 || label.front() == '-' || label.back() == '-') return "";
        for (char c : label)
            if (!((c >= 'a' && c <= 'z') || digit(c) || c == '-')) return "";
        ++labels;
        last = label;
        if (dot == std::string::npos) break;
        start = dot + 1;
    }
    if (labels < 2 || allDigits(last)) return "";
    if (slash != std::string::npos)
        for (size_t i = slash; i < url.size(); ++i) {
            const unsigned char c = static_cast<unsigned char>(url[i]);
            if (c <= 0x20 || c > 0x7e || c == '#' || c == '\\') return "";
        }
    return host;
}

Result<Body> Parse(const std::vector<uint8_t>& b) {
    const char* layout = "the body is url_len (2) | url | pointer_len (1) | pointer | first_height (4) | interval (4) | rounds (2) | form (1) | decimals (1)";
    if (b.size() < 2) return refused(layout);
    Body out;
    const size_t un = static_cast<size_t>(rdLE(b, 0, 2));
    if (un == 0 || un > kMaxUrlBytes) return refused("the URL is 1 to " + std::to_string(kMaxUrlBytes) + " bytes");
    if (b.size() < 2 + un + 1) return refused(layout);
    out.url.assign(b.begin() + 2, b.begin() + 2 + static_cast<long>(un));
    const size_t pn = static_cast<size_t>(b[2 + un]);
    const size_t fixed = 2 + un + 1 + pn;
    if (b.size() != fixed + 4 + 4 + 2 + 1 + 1) return refused(layout + std::string(", exactly"));
    out.pointer.assign(b.begin() + static_cast<long>(2 + un + 1), b.begin() + static_cast<long>(fixed));
    out.first_height = static_cast<uint32_t>(rdLE(b, fixed, 4));
    out.interval = static_cast<uint32_t>(rdLE(b, fixed + 4, 4));
    out.rounds = static_cast<uint16_t>(rdLE(b, fixed + 8, 2));
    const uint8_t form = b[fixed + 10];
    out.decimals = b[fixed + 11];
    out.host = HostOf(out.url);
    if (out.host.empty())
        return refused("the URL is https:// and a host name (lower-case letters, digits, '-', '.'; two labels or more, the last not "
                       "all digits; no IP address, no port, no user part), then nothing or a path from '/' of printable ASCII "
                       "without space or '#'");
    if (pn > kMaxPointerBytes) return refused("the JSON pointer is at most " + std::to_string(kMaxPointerBytes) + " bytes");
    if (!printable(out.pointer) || (!out.pointer.empty() && out.pointer[0] != '/'))
        return refused("the JSON pointer is empty (the whole document) or begins with '/', in printable ASCII");
    if (out.rounds == 0 || out.rounds > kMaxRounds) return refused("rounds is 1 to " + std::to_string(kMaxRounds));
    if (out.first_height == 0) return refused("the first round's height is above 0");
    if (out.rounds == 1 && out.interval != 0) return refused("one round has interval 0");
    if (out.rounds > 1 && out.interval < kMinIntervalBlocks)
        return refused("the rounds are at least " + std::to_string(kMinIntervalBlocks) + " blocks apart");
    if (static_cast<uint64_t>(out.first_height) + static_cast<uint64_t>(out.interval) * (out.rounds - 1u) > 0xFFFFFFFFull)
        return refused("the last round's height does not fit 4 bytes");
    if (form == 0) {
        out.form = Form::Number;
        if (out.decimals > kMaxDecimals) return refused("a number is rounded to 0 to " + std::to_string(kMaxDecimals) + " decimals");
    } else if (form == 1) {
        out.form = Form::Text;
        if (out.decimals != 0) return refused("a text source has decimals 0");
    } else {
        return refused("the form is 0 (a number) or 1 (text), not " + std::to_string(form));
    }
    return out;
}

std::vector<uint8_t> Encode(const Body& body) {
    std::vector<uint8_t> b;
    wrLE(b, body.url.size(), 2);
    b.insert(b.end(), body.url.begin(), body.url.end());
    b.push_back(static_cast<uint8_t>(body.pointer.size()));
    b.insert(b.end(), body.pointer.begin(), body.pointer.end());
    wrLE(b, body.first_height, 4);
    wrLE(b, body.interval, 4);
    wrLE(b, body.rounds, 2);
    b.push_back(static_cast<uint8_t>(body.form));
    b.push_back(body.decimals);
    return b;
}

bool IsSourceEvent(const std::string& event_id) { return event_id.rfind(kEventPrefix, 0) == 0; }

}  // namespace outside_source

}  // namespace transaction

}  // namespace zoobc
