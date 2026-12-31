// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// The event ids of the registry's release votes ("ZBCREL1:<kind>:<payload>"): how they are written and read. Text only,
// no state: what the votes do is consensus/release_governance.h, which includes this. Apart from it so that the
// command-line tools, which only ask whether an id is such a vote, do not carry the chain's state with them.
#include <string>

namespace zoobc::consensus::release_governance {

constexpr char PREFIX[] = "ZBCREL1:";
constexpr char VETO_KIND[] = "veto";
constexpr char AUTHORITY_KIND[] = "authority";

inline std::string VetoEventId(const std::string& version) { return std::string(PREFIX) + VETO_KIND + ":" + version; }
inline std::string AuthorityEventId(const std::string& new_authority_hex) { return std::string(PREFIX) + AUTHORITY_KIND + ":" + new_authority_hex; }
inline bool IsReleaseEvent(const std::string& event_id) { return event_id.rfind(PREFIX, 0) == 0; }

// "ZBCREL1:<kind>:<payload>" -> kind, payload. False for anything else.
inline bool ParseReleaseEvent(const std::string& event_id, std::string* kind, std::string* payload) {
    const std::string prefix(PREFIX);
    if (event_id.compare(0, prefix.size(), prefix) != 0) return false;
    const std::string rest = event_id.substr(prefix.size());
    const auto colon = rest.find(':');
    if (colon == std::string::npos || colon == 0 || colon + 1 >= rest.size()) return false;
    const std::string k = rest.substr(0, colon);
    if (k != VETO_KIND && k != AUTHORITY_KIND) return false;
    if (kind) *kind = k;
    if (payload) *payload = rest.substr(colon + 1);
    return true;
}

}  // namespace zoobc::consensus::release_governance
