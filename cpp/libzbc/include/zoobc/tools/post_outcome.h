// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// The one reading of the answer to a transaction's POST, for every program that sends one: the command-line tools
// (tools/tx_common.h post_outcome, zbc-cli submit, the multisig submit) and the MetaMask adapter (tools/eth-rpc-adapter.cpp).
// Only a node's own words refuse; a failed answer that is not a node's refusal is never called one (0.6.5: gateway item
// 8 C; second look N7: the adapter read every non-2xx as "rejected").
#ifndef ZOOBC_TOOLS_POST_OUTCOME_H
#define ZOOBC_TOOLS_POST_OUTCOME_H

#include <string>

#include "zoobc/common/http_lib.h"
#include "nlohmann/json.hpp"

namespace zoobc {
namespace tools {

// Whose words a 4xx carries. A gateway answers its own refusals, made before it forwards anything (RATE_LIMITED,
// UPSTREAM_VISITOR_BUSY, PAYLOAD_TOO_LARGE, INVALID_*, FORBIDDEN_*, NOT_IN_ALLOWLIST, MISSING_HOST, ...), as
// {"error":"<CODE>","message":"<words>"}: an upper-case code, no "success", no "code" (GatewayCode). A node answers a
// refusal in words, as JsonSerializer::ErrorToJson writes them, {"success":false,"error":"<its words>","code":<status>}:
// a JSON answer whose "error" is a text and not such a code is a node's (NodeWords). Anything else (an HTML page, an
// empty body, JSON with no error text) is nobody's words.
inline std::string GatewayCode(const nlohmann::json& j) {
    if (!j.is_object() || j.contains("success") || j.contains("code") || !j.contains("error") || !j["error"].is_string()) return "";
    const std::string c = j["error"].get<std::string>();
    if (c.empty() || c.size() > 64 || !(c[0] >= 'A' && c[0] <= 'Z')) return "";
    for (const char ch : c) if (!((ch >= 'A' && ch <= 'Z') || (ch >= '0' && ch <= '9') || ch == '_')) return "";
    return c;
}
inline bool NodeWords(const nlohmann::json& j) {
    return j.is_object() && j.contains("error") && j["error"].is_string() && !j["error"].get<std::string>().empty() &&
           GatewayCode(j).empty();
}

// What a POST that did not end accepted came to (http_code 0: no answer, transport_error says why; body: the answer
// parsed, a discarded value when it was no JSON):
//   not_sent      no connection was made; or this request was not taken: a 429 (too many requests, a node's or a
//                 gateway's), a node's own 503 in its words (refused for load before anything was staged: memory,
//                 staging full, a full pool, emergency mode, CPU, threads, descriptors; send the same bytes again after
//                 its Retry-After: B34 item 4), a gateway's own refusal to forward it (its upper-case code). The same
//                 signed bytes may be sent again; a send before this one may still have reached a node (read the status
//                 by hash).
//   not_accepted  a redirect: that URL took nothing.
//   refused       a node's own refusal, in its words: final for these signed bytes, nothing of them was executed.
//   unknown       it may have reached a node: a read or write that broke after connecting, any other 5xx (a node's 500, a
//                 gateway's 502 or 504 after forwarding, its UPSTREAM_OUTCOME_UNKNOWN), a 2xx that does not name this transaction, a 4xx in
//                 nobody's words. Only the same signed bytes may be sent again (one hash, never executed twice), never a
//                 new signature; secret material of the transaction is kept as for an accepted one.
inline const char* PostOutcome(int http_code, httplib::Error transport_error, const nlohmann::json& body) {
    if (http_code == 0) {
        switch (transport_error) {
            case httplib::Error::Connection: case httplib::Error::ConnectionTimeout: case httplib::Error::BindIPAddress:
            case httplib::Error::ProxyConnection: case httplib::Error::SSLConnection: case httplib::Error::SSLLoadingCerts:
            case httplib::Error::SSLServerVerification: case httplib::Error::SSLServerHostnameVerification:
                return "not_sent";
            default:
                return "unknown";
        }
    }
    if (http_code >= 300 && http_code < 400) return "not_accepted";   // a redirect: that URL took nothing
    if (http_code == 503 && NodeWords(body)) return "not_sent";        // a node refused for load: nothing was taken (B34 item 4)
    if (http_code >= 500 || (http_code >= 200 && http_code < 300)) return "unknown";
    if (http_code == 429) return "not_sent";
    if (NodeWords(body)) return "refused";
    if (!GatewayCode(body).empty()) return "not_sent";
    return "unknown";
}

}  // namespace tools
}  // namespace zoobc

#endif  // ZOOBC_TOOLS_POST_OUTCOME_H
