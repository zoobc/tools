// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#pragma once
// The node's one sanitiser for text that came from outside (a peer's answer or error message, a request field, a
// transaction's path or property) on its way to a log line. A newline in such text would start a line the node never
// wrote (a forged warning or update instruction) and its length is the stranger's to pick: control bytes (all but
// tab) and DEL are written as \xNN and the text is cut at `max_bytes`, with a note of what was left out. Bytes from
// 0x80 up pass unchanged (UTF-8 stays readable; none of them breaks a line). Used by Logger::SanitizeForLog (every
// Logger line) and by zoobc::Error (every error message, which the node prints directly in many places).
#include <cstddef>
#include <string>

namespace zoobc {

inline std::string EscapeForLog(std::string text, size_t max_bytes, const char* cut_note = " more bytes not logged") {
    static const char* const kHex = "0123456789abcdef";
    size_t i = 0;
    for (; i < text.size(); ++i) {   // the common case, nothing to change: the text is returned as it came
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if ((c < 0x20 && c != '\t') || c == 0x7f || i >= max_bytes) break;
    }
    if (i == text.size()) return text;
    std::string out(text, 0, i);
    for (; i < text.size() && out.size() < max_bytes; ++i) {
        const unsigned char c = static_cast<unsigned char>(text[i]);
        if ((c < 0x20 && c != '\t') || c == 0x7f) {
            out += "\\x";
            out += kHex[c >> 4];
            out += kHex[c & 0x0f];
        } else {
            out += static_cast<char>(c);
        }
    }
    if (i < text.size()) out += " ...(" + std::to_string(text.size() - i) + cut_note + ")";
    return out;
}

}  // namespace zoobc
