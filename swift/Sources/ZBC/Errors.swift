// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation

/// Exit codes and error classes of spec/cli-contract.md section 5.
public enum ExitCode {
    public static let ok = 0, internalError = 1, usage = 2, nodeUnreachable = 3, insufficientBalance = 4, feeTooLow = 5
    public static let rejected = 6, notFound = 7, timeout = 8, nodeBusy = 9, verifyFailed = 10

    public static func errorClass(_ code: Int) -> String {
        switch code {
        case 0: return "ok"; case 2: return "usage"; case 3: return "node_unreachable"; case 4: return "insufficient_balance"; case 5: return "fee_too_low"
        case 6: return "rejected"; case 7: return "not_found"; case 8: return "timeout"; case 9: return "node_busy"; case 10: return "verify_failed"
        default: return "internal"
        }
    }

    /// Classify a node's rejection into an exit code (spec/api.md section 2).
    public static func classifyNodeError(_ httpCode: Int, _ text: String) -> Int {
        if httpCode == 0 { return nodeUnreachable }
        if httpCode >= 500 { return nodeBusy }
        let t = text.lowercased()
        if t.contains("fee too low") { return feeTooLow }
        if t.contains("insufficient balance") || t.contains("insufficient spendable") || t.contains("account does not exist") { return insufficientBalance }
        if t.contains("not found") || t.contains("unknown token") || t.contains("unknown or expired token") || t.contains("unknown app") { return notFound }
        return rejected
    }
}

/// An error that carries its exit code; `extra` is merged into the JSON error object, in its order.
public struct ToolError: Error {
    /// What kind of answer made the error, where a caller has to tell them apart.
    public enum Kind { case plain, noChainNamed, answerTooLong }
    public var code: Int
    public var message: String
    public var extra: [(String, Any)]
    public var kind: Kind
    public init(_ code: Int, _ message: String, extra: [(String, Any)] = [], kind: Kind = .plain) { self.code = code; self.message = message; self.extra = extra; self.kind = kind }
    public static func usage(_ message: String) -> ToolError { ToolError(ExitCode.usage, message) }
    public static func internalError(_ message: String) -> ToolError { ToolError(ExitCode.internalError, message) }
    /// A field of `extra`, or nil.
    public func field(_ name: String) -> Any? { extra.last(where: { $0.0 == name })?.1 }
    /// The JSON error object of the contract (section 4): success, error, exit_code, error_class, then `extra`; a name given twice keeps its last value.
    public var json: [(String, Any)] {
        var m: [(String, Any)] = [("success", false), ("error", message), ("exit_code", code), ("error_class", ExitCode.errorClass(code))]
        for (k, v) in extra { if let i = m.firstIndex(where: { $0.0 == k }) { m[i].1 = v } else { m.append((k, v)) } }
        return m
    }
}

/// What was typed for this run (the command line, the text of --json-input, a line of a batch file, the values of the environment the
/// tool reads) and may be a key (spec/cli-contract.md 4): 48 or more hex characters in a row, wherever they stand; or a whole value of
/// 60 to 130 bytes that is hex but for one or two of them, a key with a slip or with its 0x. No error and no progress line repeats such
/// a value: it may be a key given one place too far, and whoever runs a tool as a child process logs its error. A hash the tool or a
/// node names stays as it is.
public enum Typed {
    public static let hexRun = 48
    private static let marks: [Unicode.Scalar] = Array("\"'=:,;/@?&()[]{}<>|".unicodeScalars)   // what an option or a JSON text puts around a value
    private static let lock = NSLock()
    private static var runs: [String] = []     // runs of hex characters, lower case
    private static var wholes: [String] = []   // whole values that are hex but for one or two characters, lower case

    @inline(__always) static func isHexScalar(_ u: Unicode.Scalar) -> Bool {
        let v = u.value
        return (v >= 48 && v <= 57) || (v >= 65 && v <= 70) || (v >= 97 && v <= 102)
    }

    /// The runs of `hexRun` or more hex characters in a text, as ranges of its scalars.
    private static func hexRuns(_ s: [Unicode.Scalar]) -> [Range<Int>] {
        var out: [Range<Int>] = []
        var i = 0
        while i < s.count {
            guard isHexScalar(s[i]) else { i += 1; continue }
            var j = i
            while j < s.count && isHexScalar(s[j]) { j += 1 }
            if j - i >= hexRun { out.append(i..<j) }
            i = j
        }
        return out
    }
    private static func text(_ s: ArraySlice<Unicode.Scalar>) -> String { var v = String.UnicodeScalarView(); v.append(contentsOf: s); return String(v) }

    /// The length of the longest run of `hexRun` or more hex characters in a text; 0 when it holds none.
    public static func longestHexRun(_ text: [Unicode.Scalar]) -> Int { hexRuns(text).map { $0.count }.max() ?? 0 }

    /// A whole value of 60 to 130 bytes of which one or two are no hex character.
    public static func hexButForTwo(_ value: String) -> Bool {
        let bytes = value.utf8.count
        guard bytes >= 60 && bytes <= 130 else { return false }
        var other = 0
        for u in value.unicodeScalars where !isHexScalar(u) { other += UTF8.width(u) }
        return other >= 1 && other <= 2
    }

    /// One of the two limits holds for this value.
    public static func mayBeAKey(_ value: String) -> Bool { !hexRuns(Array(value.unicodeScalars)).isEmpty || hexButForTwo(value) }

    /// Remember what was typed: every argument, the text of --json-input, a line of a batch file, the environment's values.
    public static func note(_ texts: String...) { note(texts) }
    public static func note(_ texts: [String]) {
        lock.lock(); defer { lock.unlock() }
        func whole(_ part: String) { if hexButForTwo(part) { wholes.append(part.lowercased()) } }
        for t in texts {
            let s = Array(t.unicodeScalars)
            for r in hexRuns(s) { runs.append(text(s[r]).lowercased()) }
            // the value as a whole, without the dashes of an option's name, and each part of it between the marks: once with white
            // space as a mark too, once without (a key pasted as a wrapped line is one part)
            whole(t)
            if t.hasPrefix("-") { let rest = String(t.drop(while: { $0 == "-" })); if !rest.isEmpty { whole(rest) } }
            for set in [marks + Array(" \t\r\n".unicodeScalars), marks] {
                var parts: [String] = [], from = 0
                for (i, u) in s.enumerated() where set.contains(u) { parts.append(text(s[from..<i])); from = i + 1 }
                parts.append(text(s[from...]))
                if parts.count > 1 { parts.forEach(whole) }
            }
        }
    }
    public static func forget() { lock.lock(); runs = []; wholes = []; lock.unlock() }

    private static func lower(_ u: Unicode.Scalar) -> Unicode.Scalar { u.value >= 65 && u.value <= 90 ? Unicode.Scalar(u.value + 32)! : u }

    /// `text` with every typed value that may be a key named, not shown: a whole value that is hex but for one or two characters, and
    /// every run of 48 or more hex characters that was typed (or holds, or is held by, one that was). Letter case does not matter.
    public static func withoutKeys(_ input: String) -> String {
        lock.lock(); let typed = runs, whole = wholes; lock.unlock()
        if typed.isEmpty && whole.isEmpty { return input }
        var s = Array(input.unicodeScalars)
        for w in whole {
            let pattern = Array(w.unicodeScalars).map(lower)
            guard !pattern.isEmpty else { continue }
            let named = Array("<\(pattern.count) characters, not repeated: they may be a key>".unicodeScalars)
            var out: [Unicode.Scalar] = [], i = 0
            while i < s.count {
                if i + pattern.count <= s.count, (0..<pattern.count).allSatisfy({ lower(s[i + $0]) == pattern[$0] }) { out += named; i += pattern.count }
                else { out.append(s[i]); i += 1 }
            }
            s = out
        }
        var out: [Unicode.Scalar] = [], from = 0
        for r in hexRuns(s) {
            let run = text(s[r]).lowercased()
            out += s[from..<r.lowerBound]
            if typed.contains(where: { run.contains($0) || $0.contains(run) }) { out += Array("<\(run.count) hex characters, not repeated: they may be a key>".unicodeScalars) }
            else { out += s[r] }
            from = r.upperBound
        }
        out += s[from...]
        return text(out[...])
    }

    /// A refused value as an error text repeats it: never one that may be a private key given in the wrong place.
    public static func shown(_ value: String) -> String {
        mayBeAKey(value) ? "a text that may be a private key (not repeated here)" : "\"\(value)\""
    }
}
