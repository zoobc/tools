// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation

/// Parameter validation and the generic body serialiser driven by spec/transactions (encodings of index.json).
public enum Body {
    /// A whole number as it is written (spec/cli-contract.md 7): the digits 0 to 9 and nothing else; `minus`: with a minus in front
    /// or without. No plus sign, no space or line end before or after, no digit of another script. The one function every number
    /// of the tool is read by.
    public static func digitsOnly(_ text: String, minus: Bool = false) -> Bool {
        var u = Substring.UnicodeScalarView(text.unicodeScalars)
        if minus, u.first == "-" { u = u.dropFirst() }
        return !u.isEmpty && u.allSatisfy { $0.value >= 48 && $0.value <= 57 }
    }

    public static func parseInteger(_ value: String, kind: String, name: String) throws -> Int64 {
        guard digitsOnly(value, minus: true) else { throw ToolError.usage("\(name) must be a whole number, got \(Typed.shown(value))") }
        let negative = value.hasPrefix("-")
        // the minus, not the value: -0 too; before the range, which would say less
        if negative && ["uint64", "uint32", "uint8"].contains(kind) { throw ToolError.usage("\(name) must not be negative, got: \(value)") }
        let range = ToolError.usage("\(name) is out of range for \(kind)")
        guard let magnitude = UInt64(negative ? String(value.dropFirst()) : value) else { throw range }
        switch kind {
        case "uint64": return Int64(bitPattern: magnitude)
        case "uint32": guard magnitude <= UInt64(UInt32.max) else { throw range }; return Int64(magnitude)
        case "uint8": guard magnitude <= 255 else { throw range }; return Int64(magnitude)
        default:
            if negative { guard magnitude <= UInt64(1) << 63 else { throw range }; return magnitude == UInt64(1) << 63 ? Int64.min : -Int64(magnitude) }
            guard magnitude <= UInt64(Int64.max) else { throw range }
            return Int64(magnitude)
        }
    }

    /// A comma list: an entry loses the spaces and tabs around it. A line end is no space of a list: the entry is refused with it.
    public static func splitList(_ s: String) -> [String] {
        s.split(separator: ",", omittingEmptySubsequences: false).map { $0.trimmingCharacters(in: CharacterSet(charactersIn: " \t")) }.filter { !$0.isEmpty }
    }

    private static func account(_ value: String, role: String, _ what: (String) -> String) throws -> ParsedAddress {
        do { return try Address.parseAccount(value, role: role) }
        catch let e as Address.Invalid { throw ToolError.usage(e.node ? e.message : what(e.message)) }
    }

    /// Check one value against its parameter kind; returns the value to keep.
    public static func validateParam(_ p: ParamDef, _ value: String) throws -> String {
        let size = value.utf8.count
        if let least = p.min_bytes, size < least { throw ToolError.usage(size == 0 ? "\(p.name) must not be empty" : "\(p.name) must be at least \(least) bytes long") }
        if let most = p.max_bytes, size > most { throw ToolError.usage("\(p.name) must be at most \(most) bytes long, got \(size)") }
        switch p.kind {
        case "privkey":
            let keys = p.list == true ? splitList(value) : [value]
            guard !keys.isEmpty, keys.allSatisfy({ Enc.isHex($0, 64) }) else {
                throw ToolError.usage(p.list == true ? "\(p.name) must be private keys of 64 hex characters, comma separated" : "\(p.name) must be 64 hex characters (a 32-byte private key)")
            }
        case "address":
            let a = try account(value, role: p.name) { "invalid \(p.name): \($0)" }
            if p.zbc_only == true && a.type != AccountType.zoobc { throw ToolError.usage("invalid \(p.name): a ZooBC account (ZBC_...) is needed here") }
        case "address_list":
            for a in splitList(value) { do { _ = try Address.parseAccount(a) } catch let e as Address.Invalid { throw ToolError.usage("invalid \(p.name) entry \(a): \(e.message)") } }
        case "split_list":   // the shares are read when the body is built; a node's name is refused here
            if let it = splitList(value).first(where: Address.isNodeName) { throw ToolError.usage("invalid \(p.name) entry \(it): \(Address.nodeName)") }
        case "key": do { _ = try Address.parseKey32(value) } catch let e as Address.Invalid { throw ToolError.usage("invalid \(p.name): \(e.message)") }
        case "int64", "uint64", "uint32", "uint8":
            let n = try parseInteger(value, kind: p.kind, name: p.name)
            // No number is negative (cli-contract.md 7): the minus is refused, so -0 too. An id may have one: 8 bytes of a hash read
            // with a sign, kind int64 and no `min`.
            if value.hasPrefix("-") && (p.kind != "int64" || (p.min ?? -1) >= 0) { throw ToolError.usage("\(p.name) must not be negative, got: \(value)") }
            func outside(_ bound: Int64?, _ wrong: (UInt64, UInt64) -> Bool, _ wrongSigned: (Int64, Int64) -> Bool) -> Bool {   // a uint64 above 2^63 - 1 is held as its bits
                bound.map { p.kind == "uint64" ? wrong(UInt64(bitPattern: n), UInt64(max(0, $0))) : wrongSigned(n, $0) } ?? false
            }
            let below = outside(p.min, <, <), above = outside(p.max, >, >)
            if below || above {
                throw ToolError.usage(p.max == nil ? "\(p.name) must be at least \(p.min!)" : "\(p.name) must be between \(p.min ?? 0) and \(p.max!)")
            }
            if p.not_zero == true && n == 0 { throw ToolError.usage("\(p.name) must not be 0") }
        case "hex32": guard Enc.isHex(value, 64) else { throw ToolError.usage("\(p.name) must be 64 hex characters (32 bytes)") }
        case "hexbytes": guard Enc.isHex(value) else { throw ToolError.usage("\(p.name) must be hex") }
        default: break
        }
        return value
    }

    /// What the generic serialiser cannot read from the parameters.
    public final class Context {
        public var sender: KeyPair?
        public var files: [String: [UInt8]]
        public var computed: [String: [UInt8]]
        public init(sender: KeyPair? = nil, files: [String: [UInt8]] = [:], computed: [String: [UInt8]] = [:]) { self.sender = sender; self.files = files; self.computed = computed }
    }

    private static func holds(_ when: String, _ params: [String: String]) throws -> Bool {
        let parts = when.components(separatedBy: " != ")
        guard parts.count == 2 else { throw ToolError.internalError("unsupported condition \(when)") }
        let v = params[parts[0]] ?? ""
        if parts[1] == "0" { return try !v.isEmpty && parseInteger(v, kind: "int64", name: parts[0]) != 0 }
        if parts[1] == "''" { return !v.isEmpty }
        throw ToolError.internalError("unsupported condition \(when)")
    }

    private static func hexOrUsage(_ v: String, _ name: String) throws -> [UInt8] { guard let b = Enc.unhex(v) else { throw ToolError.usage("\(name) must be hex") }; return b }
    private static func addr(_ v: String, _ name: String, role: String = "") throws -> ParsedAddress { try account(v, role: role) { "invalid \(name): \($0)" } }

    /// Serialise one body field.
    // Split policy (type 54): shares are basis points, 1 = 0.01%. Integer arithmetic only — never a
    // float — so 29.5 is exactly 2950 here, in every other port, and in the C++ reference.
    public static let splitPolicyMaxRecipients = 10
    public static let splitPolicyScale = 10000

    public static func percentToBasisPoints(_ pct: String, _ src: String = "share") throws -> Int {
        let parts = pct.split(separator: ".", maxSplits: 1, omittingEmptySubsequences: false)
        let intPart = parts.count > 0 ? String(parts[0]) : ""
        var frac = parts.count > 1 ? String(parts[1]) : ""
        if frac.count > 2 { throw ToolError.usage("\(src): share \(Typed.shown(pct)) takes at most two decimals") }
        while frac.count < 2 { frac += "0" }
        let digits = (intPart.isEmpty ? "0" : intPart) + frac
        guard digitsOnly(digits) else { throw ToolError.usage("\(src): share \(Typed.shown(pct)) is not a number") }
        let n = Int(digits) ?? Int.max
        if n < 1 || n > splitPolicyScale {
            throw ToolError.usage("\(src): share \(Typed.shown(pct)) must be between 0.01 and 100")
        }
        return n
    }

    public static func encodeField(_ f: FieldDef, _ params: [String: String], _ ctx: Context) throws -> [UInt8] {
        if let v = ctx.computed[f.name] { return v }
        var value = params[f.from] ?? ""
        if let wz = f.when_zero, try value.isEmpty || parseInteger(value, kind: "int64", name: f.from) <= 0 { value = params[wz] ?? "0" }
        switch f.encoding {
        case "u8": return [UInt8(try parseInteger(value, kind: "uint8", name: f.name))]
        case "u16le":
            let n = try parseInteger(value, kind: "uint32", name: f.name)
            if n > 65535 { throw ToolError.usage("\(f.name) must be between 0 and 65535") }   // refused, never cut
            return LE.u16(Int(n))
        case "u32le": return LE.u32(UInt32(try parseInteger(value, kind: "uint32", name: f.name)))
        case "u64le": return LE.i64(try parseInteger(value, kind: "int64", name: f.name))
        case "hex":
            let b = try hexOrUsage(value, f.from)
            if let size = f.size, b.count != size { throw ToolError.usage("\(f.from) must be \(size) bytes (\(2 * size) hex)") }
            return b
        case "hex16":
            let b = try hexOrUsage(value, f.from)
            if b.count > 65535 { throw ToolError.usage("\(f.from) is longer than 65535 bytes") }   // its length is written in 2 bytes
            return LE.u16(b.count) + b
        case "bytes32": let b = try ctx.files[f.from] ?? hexOrUsage(value, f.from); return LE.u32(UInt32(b.count)) + b
        case "str8":
            let b = Array(value.utf8)
            if b.count > 255 { throw ToolError.usage("\(f.from) is longer than 255 bytes") }
            return [UInt8(b.count)] + b
        case "str16":
            let b = Array(value.utf8)
            if b.count > 65535 { throw ToolError.usage("\(f.from) is longer than 65535 bytes") }
            return LE.u16(b.count) + b
        case "str32": let b = Array(value.utf8); return LE.u32(UInt32(b.count)) + b
        case "address": return try addr(value, f.from, role: f.from).bytes
        case "address32": let a = try addr(value, f.from, role: f.from).bytes; return LE.u32(UInt32(a.count)) + a
        case "address8": let a = try addr(value, f.from, role: f.from).bytes; return [UInt8(a.count)] + a
        case "address_list": return try splitList(value).flatMap { try addr($0, f.from).bytes }
        case "address_list8":
            let items = splitList(value)
            if items.count > 255 { throw ToolError.usage("\(f.from): at most 255 entries") }
            return [UInt8(items.count)] + (try items.flatMap { try addr($0, f.from).bytes })
        case "split_list8":
            var items = splitList(value)
            if items.count == 1 && (items[0] == "clear" || items[0] == "none") { items = [] }
            if items.count > splitPolicyMaxRecipients {
                throw ToolError.usage("\(f.from): at most \(splitPolicyMaxRecipients) recipients")
            }
            var out: [UInt8] = [UInt8(items.count)]
            var total = 0
            for it in items {
                guard let eq = it.firstIndex(of: "=") else {
                    throw ToolError.usage("\(f.from): \(Typed.shown(it)) is not ADDRESS=PERCENT")
                }
                let pct = String(it[it.index(after: eq)...]).trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
                let bp = try percentToBasisPoints(pct, f.from)
                total += bp
                let a = try addr(String(it[..<eq]).trimmingCharacters(in: CharacterSet(charactersIn: " \t")), f.from).bytes
                out += [UInt8(a.count)] + a + LE.u16(bp)
            }
            if total > splitPolicyScale {
                throw ToolError.usage("\(f.from): shares add up to more than 100%")
            }
            return out
        case "sender_address": guard let s = ctx.sender else { throw ToolError.internalError("no sender") }; return s.accountBytes
        case "pubkey_of_key": guard let kp = try? KeyPair(hex: value) else { throw ToolError.usage("\(f.from) must be 64 hex characters (a 32-byte private key)") }; return kp.publicKey
        case "key32": do { return try Address.parseKey32(value) } catch let e as Address.Invalid { throw ToolError.usage("invalid \(f.from): \(e.message)") }
        case "literal": return Enc.unhex(f.value ?? "") ?? []
        case "custom": throw ToolError.internalError("field \(f.name) needs a custom hook")
        default: throw ToolError.internalError("unknown encoding \(f.encoding)")
        }
    }

    /// The whole body of a non-custom transaction.
    public static func build(_ def: TxDef, _ params: [String: String], _ ctx: Context) throws -> [UInt8] {
        var out: [UInt8] = []
        for f in def.body {
            if let w = f.when, !(try holds(w, params)) { continue }
            out += try encodeField(f, params, ctx)
        }
        return out
    }
}
