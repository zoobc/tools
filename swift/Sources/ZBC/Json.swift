// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation

/// A JSON value as it was written: a number keeps its text, so that 2 and 2.0, and a whole number beyond 2^53 or 2^63, stay
/// what the node sent (spec/api.md: `signing_version` and a price are whole numbers at their full width); an object keeps the
/// order of its members.
public indirect enum JSON {
    case null
    case bool(Bool)
    /// The number's own text.
    case number(String)
    case string(String)
    case array([JSON])
    case object([(key: String, value: JSON)])

    /// A member of an object (the last of that name), or nil.
    public subscript(_ key: String) -> JSON? {
        guard case .object(let members) = self else { return nil }
        return members.last(where: { $0.key == key })?.value
    }
    public func has(_ key: String) -> Bool { self[key] != nil }
    public var isObject: Bool { if case .object = self { return true }; return false }
    public var isNull: Bool { if case .null = self { return true }; return false }
    public var string: String? { if case .string(let s) = self { return s }; return nil }
    public var bool: Bool? { if case .bool(let b) = self { return b }; return nil }
    public var array: [JSON]? { if case .array(let a) = self { return a }; return nil }
    public var members: [(key: String, value: JSON)]? { if case .object(let m) = self { return m }; return nil }
    /// Whether this is a number written as a whole number: no fraction and no exponent, whatever its value.
    public var isInteger: Bool {
        guard case .number(let t) = self else { return false }
        return !t.utf8.contains(where: { $0 == UInt8(ascii: ".") || $0 == UInt8(ascii: "e") || $0 == UInt8(ascii: "E") })
    }
    /// A whole number that fits 64 bits with a sign, or nil.
    public var int64: Int64? {
        guard isInteger, case .number(let t) = self else { return nil }
        return Int64(t)
    }
    /// A whole number from 0 up that fits 64 bits without a sign, or nil.
    public var uint64: UInt64? {
        guard isInteger, case .number(let t) = self else { return nil }
        if t.hasPrefix("-") { return t.dropFirst().allSatisfy({ $0 == "0" }) ? 0 : nil }
        return UInt64(t)
    }
    /// What a node writes in a member: a text, a whole number of 64 bits with a sign, true or false.
    public enum Kind { case text, whole, truth }
    public func isOf(_ kind: Kind) -> Bool {
        switch kind {
        case .text: return string != nil
        case .whole: return int64 != nil
        case .truth: return bool != nil
        }
    }
    /// Whether this is an object whose members are of the kinds the node writes. A member that is not there says nothing. What a
    /// command signs is read from an answer only when this holds (spec/commands.md, the preface).
    public func hasKinds(_ kinds: [(name: String, kind: Kind)]) -> Bool { isObject && kinds.allSatisfy { k in self[k.name].map { $0.isOf(k.kind) } ?? true } }

    /// Whether a value counts as given: not absent, null, false, 0, "" or an empty list or object.
    public var isSet: Bool {
        switch self {
        case .null: return false
        case .bool(let b): return b
        case .number(let t): return Double(t) != 0
        case .string(let s): return !s.isEmpty
        case .array(let a): return !a.isEmpty
        case .object(let m): return !m.isEmpty
        }
    }
    /// The value as a text: a string is itself, anything else its JSON.
    public var text: String { string ?? JSONText.dumps(self, ascii: false) }

    /// From what JSONSerialization reads (the vectors of a test).
    public init(any: Any?) {
        guard let v = any else { self = .null; return }
        if v is NSNull { self = .null; return }
        if let s = v as? String { self = .string(s); return }
        if let n = v as? NSNumber {
            if "\(type(of: n))".contains("Boolean") || type(of: v) == Bool.self { self = .bool(n.boolValue) } else { self = .number(n.stringValue) }
            return
        }
        if let a = v as? [Any] { self = .array(a.map { JSON(any: $0) }); return }
        if let d = v as? [String: Any] { self = .object(d.keys.sorted().map { (key: $0, value: JSON(any: d[$0])) }); return }
        self = .string(String(describing: v))
    }

    /// Parse JSON text; nil for anything that is no JSON (spec/api.md 1): bytes that are no UTF-8, half of a surrogate pair in any
    /// text or name, NaN, Infinity, a trailing comma, a number with a leading zero, text after the value. Nothing is replaced and
    /// nothing is guessed. Of two members of one name the last counts, in the place of the first. Every JSON the tool takes is
    /// read here: --json-input, a node's answer, a --request file, the answer file of verify-wallet-notice and the notice in it.
    public static func parse(_ bytes: [UInt8]) -> JSON? {
        Enc.text(bytes).flatMap { parse($0) }
    }
    public static func parse(_ text: String) -> JSON? {
        var p = Parser(s: Array(text.unicodeScalars))
        p.space()
        guard let v = p.value(0) else { return nil }
        p.space()
        return p.i == p.s.count ? v : nil
    }

    private struct Parser {
        let s: [Unicode.Scalar]
        var i = 0
        mutating func space() { while i < s.count, s[i] == " " || s[i] == "\t" || s[i] == "\n" || s[i] == "\r" { i += 1 } }
        mutating func word(_ w: String) -> Bool {
            let u = Array(w.unicodeScalars)
            guard i + u.count <= s.count, Array(s[i..<(i + u.count)]) == u else { return false }
            i += u.count; return true
        }
        mutating func value(_ depth: Int) -> JSON? {
            guard i < s.count, depth < 500 else { return nil }
            switch s[i] {
            case "{":
                i += 1; space()
                var members: [(key: String, value: JSON)] = [], places: [[UInt8]: Int] = [:]   // names compared byte by byte, not as a String does
                if i < s.count, s[i] == "}" { i += 1; return .object(members) }
                while true {
                    space()
                    guard i < s.count, s[i] == "\"", let k = string() else { return nil }
                    space()
                    guard i < s.count, s[i] == ":" else { return nil }
                    i += 1; space()
                    guard let v = value(depth + 1) else { return nil }
                    let name = Array(k.utf8)
                    if let at = places[name] { members[at].value = v } else { places[name] = members.count; members.append((key: k, value: v)) }
                    space()
                    guard i < s.count else { return nil }
                    if s[i] == "," { i += 1; continue }
                    if s[i] == "}" { i += 1; return .object(members) }
                    return nil
                }
            case "[":
                i += 1; space()
                var items: [JSON] = []
                if i < s.count, s[i] == "]" { i += 1; return .array(items) }
                while true {
                    space()
                    guard let v = value(depth + 1) else { return nil }
                    items.append(v); space()
                    guard i < s.count else { return nil }
                    if s[i] == "," { i += 1; continue }
                    if s[i] == "]" { i += 1; return .array(items) }
                    return nil
                }
            case "\"": return string().map { .string($0) }
            case "t": return word("true") ? .bool(true) : nil
            case "f": return word("false") ? .bool(false) : nil
            case "n": return word("null") ? .null : nil
            default: return number()
            }
        }
        mutating func digits() -> Int { let from = i; while i < s.count, s[i].value >= 48, s[i].value <= 57 { i += 1 }; return i - from }
        mutating func number() -> JSON? {
            let from = i
            if i < s.count, s[i] == "-" { i += 1 }
            guard i < s.count else { return nil }
            if s[i] == "0" { i += 1 } else if digits() == 0 { return nil }
            if i < s.count, s[i] == "." { i += 1; if digits() == 0 { return nil } }
            if i < s.count, s[i] == "e" || s[i] == "E" {
                i += 1
                if i < s.count, s[i] == "+" || s[i] == "-" { i += 1 }
                if digits() == 0 { return nil }
            }
            var v = String.UnicodeScalarView(); v.append(contentsOf: s[from..<i])
            return .number(String(v))
        }
        mutating func hex4() -> UInt32? {
            guard i + 4 <= s.count else { return nil }
            var v: UInt32 = 0
            for k in 0..<4 {
                let c = s[i + k].value
                let d: UInt32
                switch c { case 48...57: d = c - 48; case 65...70: d = c - 55; case 97...102: d = c - 87; default: return nil }
                v = v << 4 | d
            }
            i += 4; return v
        }
        mutating func string() -> String? {
            i += 1
            var out = String.UnicodeScalarView()
            while i < s.count {
                let c = s[i]; i += 1
                if c == "\"" { return String(out) }
                if c.value < 0x20 { return nil }
                guard c == "\\" else { out.append(c); continue }
                guard i < s.count else { return nil }
                let e = s[i]; i += 1
                switch e {
                case "\"": out.append("\""); case "\\": out.append("\\"); case "/": out.append("/")
                case "b": out.append(Unicode.Scalar(8)); case "f": out.append(Unicode.Scalar(12))
                case "n": out.append("\n"); case "r": out.append("\r"); case "t": out.append("\t")
                case "u":
                    guard var v = hex4() else { return nil }
                    if v >= 0xD800, v < 0xDC00, i + 1 < s.count, s[i] == "\\", s[i + 1] == "u" {
                        let back = i
                        i += 2
                        if let low = hex4(), low >= 0xDC00, low < 0xE000 { v = 0x10000 + ((v - 0xD800) << 10) + (low - 0xDC00) } else { i = back }
                    }
                    guard let u = Unicode.Scalar(v) else { return nil }   // half of a surrogate pair is no text: it can be neither signed nor sent
                    out.append(u)
                default: return nil
                }
            }
            return nil
        }
    }
}

/// JSON text with the key order given (the tools print the contract's order).
public enum JSONText {
    /// As the tools print an answer: indented by `indent` when above 0, characters outside ASCII as they are.
    public static func encode(_ pairs: [(String, Any)], indent: Int = 0, level: Int = 0) -> String {
        if pairs.isEmpty { return "{}" }
        if indent == 0 { return "{" + pairs.map { quote($0.0) + ": " + encodeValue($0.1) }.joined(separator: ", ") + "}" }
        let pad = String(repeating: " ", count: indent * (level + 1)), end = "\n" + String(repeating: " ", count: indent * level)
        return "{" + pairs.map { "\n" + pad + quote($0.0) + ": " + encodeValue($0.1, indent: indent, level: level + 1) }.joined(separator: ",") + end + "}"
    }
    private static func list(_ items: [Any], _ indent: Int, _ level: Int) -> String {
        if items.isEmpty { return "[]" }
        if indent == 0 { return "[" + items.map { encodeValue($0) }.joined(separator: ", ") + "]" }
        let pad = String(repeating: " ", count: indent * (level + 1)), end = "\n" + String(repeating: " ", count: indent * level)
        return "[" + items.map { "\n" + pad + encodeValue($0, indent: indent, level: level + 1) }.joined(separator: ",") + end + "]"
    }
    public static func encodeValue(_ v: Any, indent: Int = 0, level: Int = 0) -> String {
        // Dynamic types first: on Linux an NSNumber holding 1 also casts to Bool, so `as Bool` alone lies.
        let t = type(of: v)
        if t == Bool.self { return (v as! Bool) ? "true" : "false" }
        if t == Int.self { return String(v as! Int) }
        if t == Int64.self { return String(v as! Int64) }
        if t == UInt32.self { return String(v as! UInt32) }
        if t == Int32.self { return String(v as! Int32) }
        if t == UInt64.self { return String(v as! UInt64) }
        if t == String.self { return quote(v as! String) }
        if let j = v as? JSON {
            switch j {
            case .null: return "null"
            case .bool(let b): return b ? "true" : "false"
            case .number(let n): return n
            case .string(let s): return quote(s)
            case .array(let a): return list(a, indent, level)
            case .object(let m): return encode(m.map { ($0.key, $0.value as Any) }, indent: indent, level: level)
            }
        }
        switch v {
        case let s as String: return quote(s)
        case let p as [(String, Any)] where !p.isEmpty || t == [(String, Any)].self: return encode(p, indent: indent, level: level)   // an empty list casts to anything
        case let n as NSNumber:
            if "\(type(of: n))".contains("Boolean") { return n.boolValue ? "true" : "false" }
            return n.stringValue
        case let d as [String: Any]: return encode(d.keys.sorted().map { ($0, d[$0]!) }, indent: indent, level: level)
        case let a as [Any]: return list(a, indent, level)
        case is NSNull: return "null"
        default: return quote(String(describing: v))
        }
    }
    public static func quote(_ s: String) -> String {
        var out = "\""
        for u in s.unicodeScalars {
            switch u {
            case "\"": out += "\\\""; case "\\": out += "\\\\"; case "\n": out += "\\n"; case "\r": out += "\\r"; case "\t": out += "\\t"
            default:
                if u.value == 8 { out += "\\b" } else if u.value == 12 { out += "\\f" }
                else if u.value < 0x20 { out += String(format: "\\u%04x", u.value) } else { out.unicodeScalars.append(u) }
            }
        }
        return out + "\""
    }
    /// On one line, in ASCII when `ascii`: what goes to a node, and what an error quotes of an answer.
    public static func dumps(_ v: Any, ascii: Bool = true) -> String {
        let t = encodeValue(v)
        guard ascii, t.utf8.contains(where: { $0 > 0x7e }) else { return t }
        // only texts hold such characters, and quote() left them as they are: write them as \u escapes
        var out = ""
        for u in t.unicodeScalars {
            if u.value <= 0x7f { out.unicodeScalars.append(u) }
            else if u.value > 0xffff { let w = u.value - 0x10000; out += String(format: "\\u%04x\\u%04x", 0xD800 + (w >> 10), 0xDC00 + (w & 0x3ff)) }
            else { out += String(format: "\\u%04x", u.value) }
        }
        return out
    }
}
