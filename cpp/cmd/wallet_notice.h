// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// wallet_notice.h: the chain's wallet update notice, checked the way a gateway takes the wallet by it.
//
// The chain's wallet publisher (config/wallet-publishers.txt: the account the published wallet page pins) publishes the
// wallet with a dataset row, property "wallet.release", on its own account
// (scripts/mac/zbc-anchor --announce-wallet): JSON {"version","url","sha256","published","sig"}, where sig is
// Ed25519 by the authority's key over the UTF-8 text
//     ZBC-UPDATE-NOTICE-v1|<version>|<sha256 lower case>|<url>|<published>
// (tools/airgap.h WALLET_NOTICE_TAG; the wallet page checks the same text). Anybody can write a dataset row ONTO an
// account, so a row counts only when its setter IS the authority; of those the newest (the highest height) is the
// notice: last write wins. Nothing older is fallen back to: a newest row that fails is a refusal, not a reason to
// take the one before it.
//
// check_wallet_notice() reads a node's answer to GET /api/v1/accounts/<authority>/datasets/own/wallet.release (one row,
// or {"found":false}; the listing .../datasets?property=wallet.release is read the same way) and says one of three things:
// OK (the notice, its fields), NONE (no row set by the authority) or REFUSED (why). With `now` (the reader's clock, unix
// seconds) a notice published more than 10 minutes after it, or a time that reads as milliseconds, is refused: a gateway
// never takes a notice it would then have to call "newer" than every genuine one.
// zbc-cli verify-wallet-notice prints it for installer/scripts/zoobc-gateway-wallet.sh.
#pragma once

#include "zoobc/crypto/signature.h"
#include "zoobc/crypto/slip10.h"

#include "nlohmann/json.hpp"

#include <cstdint>
#include <string>
#include <vector>

namespace zoobc::tools::wallet_notice {

inline constexpr const char* kProperty = "wallet.release";
inline constexpr const char* kTag = "ZBC-UPDATE-NOTICE-v1";
inline constexpr int64_t kFutureSlack = 600;              // seconds a notice may be ahead of the reader's clock
inline constexpr int64_t kMillisecondsFrom = 100000000000; // 10^11 s is the year 5138: a larger time is milliseconds

enum class Verdict { Ok, None, Refused };

struct Result {
    Verdict verdict = Verdict::Refused;
    std::string reason;           // NONE / REFUSED: one plain sentence
    std::string version, sha256, url;
    int64_t published = 0;
    int64_t height = 0;
};

namespace detail {
inline std::string lower(std::string s) { for (auto& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c))); return s; }
inline bool is_hex(const std::string& s) {
    for (char c : s) if (!std::isxdigit(static_cast<unsigned char>(c))) return false;
    return !s.empty();
}
inline std::vector<uint8_t> unhex(const std::string& s) {
    std::vector<uint8_t> out;
    for (size_t i = 0; i + 1 < s.size(); i += 2) out.push_back(static_cast<uint8_t>(std::stoi(s.substr(i, 2), nullptr, 16)));
    return out;
}
// An account as the 64-hex Ed25519 key, from "ZBC_…", 64 hex or 72 hex (00000000 + key, the node's 36-byte form).
// Empty when it is none of those.
inline std::string account_key_hex(const std::string& a) {
    if (a.rfind("ZBC_", 0) == 0) {
        auto d = zoobc::crypto::ZoobcAddress::Decode(a);
        if (!d.IsOk() || d.Value().size() != 32) return "";
        static const char* H = "0123456789abcdef";
        std::string h;
        for (uint8_t b : d.Value()) { h += H[b >> 4]; h += H[b & 15]; }
        return h;
    }
    std::string h = lower(a);
    if (h.size() == 72 && h.compare(0, 8, "00000000") == 0) h = h.substr(8);
    return h.size() == 64 && is_hex(h) ? h : "";
}
// The version as the publisher writes it (V2.17): 1 to 32 of letters, digits, '.', '_' and '-', a letter or digit first.
inline bool version_shape(const std::string& v) {
    if (v.empty() || v.size() > 32 || !std::isalnum(static_cast<unsigned char>(v[0]))) return false;
    for (char c : v) if (!std::isalnum(static_cast<unsigned char>(c)) && c != '.' && c != '_' && c != '-') return false;
    return true;
}
// An https address with a host, at most 512 characters, and nothing a shell line or a header could split on.
inline bool url_shape(const std::string& u) {
    if (u.size() > 512 || u.rfind("https://", 0) != 0) return false;
    const std::string rest = u.substr(8);
    if (rest.empty() || rest[0] == '/' || rest[0] == ':' || rest[0] == '@') return false;
    for (char c : u) {
        const unsigned char x = static_cast<unsigned char>(c);
        if (x <= 0x20 || x >= 0x7f || c == '"' || c == '\'' || c == '\\' || c == '<' || c == '>' || c == '`') return false;
    }
    const size_t end = rest.find_first_of("/?#");
    const std::string authority = rest.substr(0, end);
    return authority.find('@') == std::string::npos && !authority.empty();
}
inline Result refused(const std::string& why, int64_t height) { Result r; r.verdict = Verdict::Refused; r.reason = why; r.height = height; return r; }
}  // namespace detail

// `answer`: the node's JSON answer ({"datasets":[{setter, recipient, property, value, height, ...}]});
// `authority`: the publisher's account (ZBC_…, 64 or 72 hex): a gateway's PINNED value, never one a node names.
inline Result check_wallet_notice(const nlohmann::json& given, const std::string& authority, int64_t now = 0) {
    using detail::refused;
    const std::string auth = detail::account_key_hex(authority);
    if (auth.empty()) return refused("the publisher is not an account address", 0);
    nlohmann::json answer = given;
    if (answer.is_object() && answer.contains("found") && !answer.contains("datasets")) {   // the own-row answer
        if (!answer["found"].is_boolean()) return refused("the node's answer is not one row", 0);
        // The route answers only a row the account set on itself: another setter or recipient is a node that lies.
        if (answer["found"].get<bool>()) {
            auto field = [&](const char* k) { return answer.contains(k) && answer[k].is_string() ? answer[k].get<std::string>() : std::string(); };
            if (detail::account_key_hex(field("setter")) != auth || detail::account_key_hex(field("recipient")) != auth)
                return refused("the node answered a row the publisher did not set on itself (setter " + field("setter").substr(0, 16) +
                               "…): not the publisher's notice", 0);
        }
        answer = answer["found"].get<bool>() ? nlohmann::json{{"datasets", nlohmann::json::array({given})}}
                                             : nlohmann::json{{"datasets", nlohmann::json::array()}};
    }
    if (!answer.is_object() || !answer.contains("datasets") || !answer["datasets"].is_array())
        return refused("the node's answer holds no datasets list", 0);

    const nlohmann::json* newest = nullptr;
    int64_t newest_h = -1;
    bool tie_differs = false;
    size_t others = 0;
    for (const auto& row : answer["datasets"]) {
        if (!row.is_object() || !row.contains("property") || !row["property"].is_string() || row["property"] != kProperty) continue;
        const std::string setter = row.contains("setter") && row["setter"].is_string() ? row["setter"].get<std::string>() : "";
        if (detail::account_key_hex(setter) != auth) { ++others; continue; }
        const int64_t h = row.contains("height") && row["height"].is_number_integer() ? row["height"].get<int64_t>() : -1;
        if (h < 0) continue;
        if (h > newest_h) { newest = &row; newest_h = h; tie_differs = false; }
        else if (h == newest_h && row.value("value", std::string()) != newest->value("value", std::string())) tie_differs = true;
    }
    if (!newest) {
        Result r; r.verdict = Verdict::None;
        r.reason = "no wallet.release set by the publisher" +
                   (others ? " (" + std::to_string(others) + " row(s) set by other accounts ignored)" : std::string());
        return r;
    }
    if (tie_differs) return refused("two different notices set at one height", newest_h);

    const nlohmann::json v = nlohmann::json::parse(newest->value("value", std::string()), nullptr, false);
    if (!v.is_object()) return refused("the notice is not a JSON object", newest_h);
    auto text = [&](const char* k) { return v.contains(k) && v[k].is_string() ? v[k].get<std::string>() : std::string("\x01"); };
    Result r;
    r.height = newest_h;
    r.version = text("version");
    r.sha256 = text("sha256");
    r.url = text("url");
    const std::string sig = text("sig");
    if (!detail::version_shape(r.version)) return refused("the notice's version is not a version", newest_h);
    if (r.sha256.size() != 64 || !detail::is_hex(r.sha256)) return refused("the notice's sha256 is not 64 hex", newest_h);
    r.sha256 = detail::lower(r.sha256);
    if (!detail::url_shape(r.url)) return refused("the notice's url is not an https address", newest_h);
    if (!v.contains("published") || !v["published"].is_number_integer() || v["published"].get<int64_t>() <= 0)
        return refused("the notice's published is not a time", newest_h);
    r.published = v["published"].get<int64_t>();
    if (r.published >= kMillisecondsFrom) return refused("the notice's published time reads as milliseconds, not seconds", newest_h);
    if (now > 0 && r.published > now + kFutureSlack)
        return refused("the notice is published " + std::to_string(r.published - now) + " s after this box's clock (more than 10 minutes ahead)", newest_h);
    if (sig.size() != 128 || !detail::is_hex(sig)) return refused("the notice carries no signature", newest_h);

    const std::string canon = std::string(kTag) + "|" + r.version + "|" + r.sha256 + "|" + r.url + "|" + std::to_string(r.published);
    auto ok = zoobc::crypto::Signature::Verify(std::vector<uint8_t>(canon.begin(), canon.end()), detail::unhex(sig), detail::unhex(auth));
    if (!ok.IsOk() || !ok.Value()) return refused("the notice's signature is not the publisher's", newest_h);
    r.verdict = Verdict::Ok;
    return r;
}

}  // namespace zoobc::tools::wallet_notice
