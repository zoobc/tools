// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation

/// Account types (spec/addresses.md section 1).
public enum AccountType {
    public static let zoobc: Int32 = 0, bitcoin: Int32 = 1, empty: Int32 = 2, estoniaEID: Int32 = 3, ethereum: Int32 = 4
    public static let bitcoinP2PKH: Int32 = 5, bitcoinP2SH: Int32 = 6, bitcoinP2WPKH: Int32 = 7, bitcoinP2WSH: Int32 = 8, bitcoinTaproot: Int32 = 9
    public static let dataset: Int32 = 10, solana: Int32 = 11, polkadot: Int32 = 12, cardano: Int32 = 13, ripple: Int32 = 14, tron: Int32 = 15, tezos: Int32 = 16
    /// A node's own account on a chain with typed node keys (NodeKeys.swift).
    public static let node: Int32 = 17
    /// An account that signs with Ed25519 and ML-DSA-44 (addresses.md 2a); these tools pay it, and do not sign for it.
    public static let quantum: Int32 = 18

    public static func name(_ t: Int32) -> String {
        switch t {
        case 0: return "ZooBC"; case 1: return "Bitcoin"; case 3: return "Estonia eID"; case 4: return "Ethereum"; case 5: return "Bitcoin P2PKH"
        case 6: return "Bitcoin P2SH"; case 7: return "Bitcoin P2WPKH"; case 8: return "Bitcoin P2WSH"; case 9: return "Bitcoin Taproot"; case 10: return "DataSet"
        case 11: return "Solana"; case 12: return "Polkadot"; case 13: return "Cardano"; case 14: return "Ripple"; case 15: return "Tron"; case 16: return "Tezos"; case 17: return "Node"; case 18: return "Quantum"
        default: return "type \(t)"
        }
    }
}

/// A recipient as the envelope carries it.
public struct ParsedAddress: Equatable {
    public let type: Int32
    public let payload: [UInt8]
    public let display: String
    /// How the text was read, when that is not obvious (a Cardano base address).
    public var note: String = ""
    /// 4-byte type LE then the payload (36 bytes for a ZooBC account).
    public var bytes: [UInt8] { Address.typed(type, payload) }
    /// The recipient_type the tools print: the account type's name.
    public var typeName: String { AccountType.name(type) }
}

/// The ZBC_/ZBQ_/ZNK_/ZBS_ text form and every recipient form of spec/addresses.md.
public enum Address {
    public static func typed(_ t: Int32, _ payload: [UInt8]) -> [UInt8] { LE.i32(t) + payload }

    /// SHA3-256(payload || prefix)[0..2]; of a ZBQ_ text the four type bytes 12000000 come first (addresses.md 2a).
    private static func checksum(_ payload: [UInt8], _ prefix: String) -> [UInt8] {
        return Array(SHA3.hash256(prefix == "ZBQ" ? typed(AccountType.quantum, payload) : payload, Array(prefix.utf8))[0..<3])
    }

    /// PREFIX_ + base32(payload || checksum) in seven groups of eight.
    public static func encode(_ payload: [UInt8], prefix: String = "ZBC") -> String? {
        guard payload.count == 32, prefix.utf8.count == 3 else { return nil }
        let check = checksum(payload, prefix)
        let s = Array(Enc.base32Encode(payload + check).utf8)
        var out = prefix
        for i in 0..<7 { out += "_" + String(decoding: s[(8 * i)..<(8 * i + 8)], as: UTF8.self) }
        return out
    }

    /// The 59 significant characters of a ZooBC address: separators (_ -) and whitespace dropped, upper case (addresses.md 2).
    public static func significant(_ text: String) -> [UInt8] {
        return Array(String(String.UnicodeScalarView(text.unicodeScalars.filter { !($0 == "_" || $0 == "-" || $0.properties.isWhitespace) })).uppercased().utf8)
    }

    /// (upper-case prefix, 32-byte payload) of a ZooBC address in any spelling, or nil.
    public static func decode(_ text: String) -> (String, [UInt8])? {
        let norm = significant(text)
        guard norm.count >= 3 else { return nil }
        let prefix = String(decoding: norm[0..<3], as: UTF8.self)
        let body = Array(norm[3...])
        guard body.count == 56, let raw = Enc.base32Decode(String(decoding: body, as: UTF8.self)), raw.count == 35 else { return nil }
        let payload = Array(raw[0..<32])
        let check = checksum(payload, prefix)
        return check == Array(raw[32..<35]) ? (prefix, payload) : nil
    }

    private static let chains: [String: String] = ["zbc": "zbc", "zoobc": "zbc", "btc": "btc", "bitcoin": "btc", "eth": "eth", "ethereum": "eth", "evm": "eth",
        "sol": "sol", "solana": "sol", "dot": "dot", "polkadot": "dot", "substrate": "dot", "ada": "ada", "cardano": "ada", "xrp": "xrp", "ripple": "xrp",
        "trx": "trx", "tron": "trx", "xtz": "xtz", "tezos": "xtz", "zbs": "zbs", "dataset": "zbs"]

    /// A text that is no address, or no account. `node`: it is a node's name or a node's own account where another account is
    /// asked; the message is then shown as it is, without anything before it.
    public struct Invalid: Error {
        public let message: String
        public let node: Bool
        public init(message: String, node: Bool = false) { self.message = message; self.node = node }
    }

    /// The chain each account type is written in: a --chain btc/ada/xrp/trx/xtz reading must agree with it.
    private static let chainOfType: [Int32: String] = [0: "zbc", 18: "zbc", 10: "zbs", 1: "btc", 5: "btc", 6: "btc", 7: "btc", 8: "btc", 9: "btc", 4: "eth",
        11: "sol", 12: "dot", 13: "ada", 14: "xrp", 15: "trx", 16: "xtz"]
    private static let chainNames: [String: String] = ["btc": "Bitcoin", "ada": "Cardano", "xrp": "Ripple", "trx": "Tron", "xtz": "Tezos"]

    private static let b32Alphabet = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".utf8)

    /// Exactly `n` hex characters.
    private static func hexN(_ s: String, _ n: Int) -> Bool {
        s.utf8.count == n && s.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 65 && $0 <= 70) || ($0 >= 97 && $0 <= 102) }
    }

    /// Shape only: PREFIX then a separator, or the bare form: 59 significant characters, ZBC/ZBQ/ZBS prefix, base32 body.
    private static func looksZbc(_ a: String) -> Bool {
        let u = Array(a.unicodeScalars)
        if u.count > 4 && (u[3] == "_" || u[3] == "-") { return true }
        let n = significant(a)
        guard n.count == 59 else { return false }
        let p = String(decoding: n[0..<3], as: UTF8.self)
        return (p == "ZBC" || p == "ZBQ" || p == "ZBS") && n[3...].allSatisfy { b32Alphabet.contains($0) }
    }

    private static func zbcForm(_ a: String) throws -> ParsedAddress {
        guard let d = decode(a) else { throw Invalid(message: "invalid ZooBC address checksum") }
        let (prefix, payload) = d
        return ParsedAddress(type: prefix == "ZBS" ? AccountType.dataset : prefix == "ZBQ" ? AccountType.quantum : AccountType.zoobc, payload: payload, display: a)
    }

    /// addresses.md 3, step 6: the reading the chain named asks for, or detection.
    private static func hinted(_ a: String, _ hint: String?) throws -> ParsedAddress {
        if a.isEmpty { throw Invalid(message: "empty address") }
        switch hint {
        case "eth":
            var h = a; if a.unicodeScalars.count > 2 && (h.hasPrefix("0x") || h.hasPrefix("0X")) { h = String(h.dropFirst(2)) }
            guard hexN(h, 40), let b = Enc.unhex(h) else { throw Invalid(message: "not a 20-byte Ethereum address") }
            return ParsedAddress(type: AccountType.ethereum, payload: b, display: a)
        case "sol":
            guard let d = Enc.base58Decode(a), d.count == 32 else { throw Invalid(message: "not a 32-byte Solana address") }
            return ParsedAddress(type: AccountType.solana, payload: d, display: a)
        case "dot":
            guard let ss = Enc.ss58Decode(a) else { throw Invalid(message: "not a valid SS58 address") }
            return ParsedAddress(type: AccountType.polkadot, payload: ss.1, display: a)
        case "zbc", "zbs": return try zbcForm(a)
        default:
            // btc, ada, xrp, trx, xtz: detection reads the address; the hint is a check, never a reading
            let p = try auto(a)
            if let h = hint, chainOfType[p.type] != h {
                throw Invalid(message: "not a \(chainNames[h] ?? "matching") address: it reads as \(AccountType.name(p.type))")
            }
            return p
        }
    }

    private static func bech32Prefixed(_ a: String) -> Bool {
        let low5 = String(a.prefix(5)).lowercased()
        return low5.hasPrefix("bc1") || low5.hasPrefix("tb1") || low5.hasPrefix("bcrt1")
    }

    private static func bech32Bitcoin(_ a: String) throws -> ParsedAddress {
        guard let sw = Enc.segwitDecode(a) else { throw Invalid(message: "invalid Bitcoin bech32 address") }
        let (version, prog) = (sw.1, sw.2)
        switch (version, prog.count) {
        case (0, 20): return ParsedAddress(type: AccountType.bitcoinP2WPKH, payload: prog, display: a)
        case (0, 32): return ParsedAddress(type: AccountType.bitcoinP2WSH, payload: prog, display: a)
        case (1, 32): return ParsedAddress(type: AccountType.bitcoinTaproot, payload: prog, display: a)
        default: throw Invalid(message: "unsupported Bitcoin witness program")
        }
    }

    private static func base58Bitcoin(_ a: String) -> ParsedAddress? {
        guard let raw = Enc.base58Decode(a), raw.count == 25, let body = Enc.base58CheckDecode(a), body.count == 21 else { return nil }
        if body[0] == 0x00 { return ParsedAddress(type: AccountType.bitcoinP2PKH, payload: Array(body[1...]), display: a) }
        if body[0] == 0x05 { return ParsedAddress(type: AccountType.bitcoinP2SH, payload: Array(body[1...]), display: a) }
        return nil
    }

    /// The main network's enterprise address (addr1v...) of a 28-byte payment key hash.
    public static func cardanoEnterprise(_ keyHash: [UInt8]) -> String { Enc.bech32EncodePlain("addr", [0x61] + keyHash) }

    private static func cardano(_ a: String) throws -> ParsedAddress {
        guard let d = Enc.bech32DecodePlain(a), d.0 == "addr", !d.1.isEmpty else { throw Invalid(message: "invalid Cardano address (a typo or a wrong checksum)") }
        let raw = d.1
        let kind = Int(raw[0] >> 4), network = Int(raw[0] & 0x0f)
        if network != 1 { throw Invalid(message: "a Cardano address of another network than the main network (network id \(network))") }
        if kind == 6 && raw.count == 29 { return ParsedAddress(type: AccountType.cardano, payload: Array(raw[1..<29]), display: a) }
        if (kind == 0 || kind == 2) && raw.count == 57 {
            // a base address (payment key + stake part) is the account of its payment key, written as its enterprise address
            let shown = cardanoEnterprise(Array(raw[1..<29]))
            return ParsedAddress(type: AccountType.cardano, payload: Array(raw[1..<29]), display: shown, note: "\(a) is read as the account \(shown) (the enterprise address of its payment key)")
        }
        switch kind {
        case 1, 3: throw Invalid(message: "a Cardano base address whose payment part is a script: no key signs for it")
        case 4: throw Invalid(message: "a Cardano pointer address: give the base (addr1q…) or enterprise (addr1v…) address of the payment key")
        case 5: throw Invalid(message: "a Cardano pointer address of a script: no key signs for it")
        case 7: throw Invalid(message: "a Cardano enterprise address of a script: no key signs for it")
        case 14, 15: throw Invalid(message: "a Cardano reward (stake) address: it holds no payment key, so it names no account")
        default: throw Invalid(message: "invalid Cardano address (a header or a length no Cardano address has)")
        }
    }

    static let oneCase = "read as a Solana key only with the chain named (--chain solana): a Solana key is written in upper and lower case letters, "
        + "and this text is in one case (but for at most one letter), as a mistyped Bitcoin bech32 address is"

    /// Detection (addresses.md 3, step 7). A text that begins like one form's address and is refused as it goes on to the forms
    /// below that carry a checksum; the forms without one (Solana, 64 hex) are never tried for such a text.
    private static func auto(_ a: String) throws -> ParsedAddress {
        var refusal: [String] = []
        let u = Array(a.unicodeScalars)
        guard let first = u.first else { throw Invalid(message: "empty address") }
        if u.count == 42 && (a.hasPrefix("0x") || a.hasPrefix("0X")) && hexN(String(a.dropFirst(2)), 40) {
            return ParsedAddress(type: AccountType.ethereum, payload: Enc.unhex(String(a.dropFirst(2)))!, display: a)
        }
        if looksZbc(a) { return try zbcForm(a) }
        if bech32Prefixed(a) { do { return try bech32Bitcoin(a) } catch let e as Invalid { refusal.append(e.message) } }
        if (first == "1" || first == "3") && u.count >= 26 && u.count <= 35, let p = base58Bitcoin(a) { return p }
        let low = String(String.UnicodeScalarView(u.prefix(11))).lowercased()
        let decided = u.count > 5 && (a.hasPrefix("addr1") || a.hasPrefix("ADDR1"))
        var cardanoNote = ""
        if low.hasPrefix("addr_test1") { cardanoNote = "a Cardano testnet address: the account is the main network's addr1… address of the same key" }
        else if low.hasPrefix("stake1") || low.hasPrefix("stake_test1") { cardanoNote = "a Cardano reward (stake) address: it holds no payment key, so it names no account" }
        else if !decided && u.count > 5 && low.hasPrefix("addr1") { cardanoNote = "invalid Cardano address (a typo or a wrong checksum)" }
        if decided { do { return try cardano(a) } catch let e as Invalid { refusal.append(e.message) } }
        if first == "T" && u.count == 34 {
            if let body = Enc.base58CheckDecode(a), body.count == 21, body[0] == 0x41 { return ParsedAddress(type: AccountType.tron, payload: Array(body[1...]), display: a) }
            refusal.append("invalid Tron address")
        }
        if first == "r" && u.count >= 25 && u.count <= 35 {
            if let body = Enc.base58CheckDecode(a, Enc.rippleAlphabet), body.count == 21, body[0] == 0x00 { return ParsedAddress(type: AccountType.ripple, payload: Array(body[1...]), display: a) }
            refusal.append("invalid Ripple address")
        }
        if a.hasPrefix("tz1") {
            if let body = Enc.base58CheckDecode(a), body.count == 23, body[0] == 0x06, body[1] == 0xa1, body[2] == 0x9f { return ParsedAddress(type: AccountType.tezos, payload: Array(body[3...]), display: a) }
            refusal.append("invalid Tezos address")
        }
        if let ss = Enc.ss58Decode(a), ss.1.count == 32 { return ParsedAddress(type: AccountType.polkadot, payload: ss.1, display: a) }
        if refusal.isEmpty && u.count >= 32 && u.count <= 44, let d = Enc.base58Decode(a), d.count == 32 {
            let lower = u.filter { $0.value >= 97 && $0.value <= 122 }.count, upper = u.filter { $0.value >= 65 && $0.value <= 90 }.count
            if min(lower, upper) > 1 { return ParsedAddress(type: AccountType.solana, payload: d, display: a) }
            refusal.append(oneCase)
        }
        if refusal.isEmpty && hexN(a, 64) { return ParsedAddress(type: AccountType.zoobc, payload: Enc.unhex(a)!, display: a) }
        if !refusal.isEmpty { throw Invalid(message: refusal.joined(separator: "; ")) }
        if let raw = Enc.base58Decode(a), raw.count > 40, raw[0] == 0x82, raw[1] == 0xd8, raw[2] == 0x18 {
            throw Invalid(message: "a Cardano Byron (legacy) address: give the Shelley address (addr1…) of the account")
        }
        if !cardanoNote.isEmpty { throw Invalid(message: cardanoNote) }
        throw Invalid(message: "unrecognised address. Supported: ZooBC (ZBC_/ZBQ_/ZBS_), Bitcoin, Ethereum, Solana, Polkadot, Cardano, Ripple, Tron, Tezos. Use --chain to force one.")
    }

    /// Whether 40 hex digits are in mixed case and their EIP-55 checksum does not match. One case only carries no checksum.
    public static func eip55Fails(_ digits: String) -> Bool {
        let d = Array(digits.utf8)
        guard d.contains(where: { $0 >= 97 && $0 <= 102 }), d.contains(where: { $0 >= 65 && $0 <= 70 }) else { return false }
        let h = Array(Enc.hex(SHA3.keccak256(Array(digits.lowercased().utf8))).utf8)
        for (i, c) in d.enumerated() where (c >= 65 && c <= 70) || (c >= 97 && c <= 102) {
            let high = h[i] >= UInt8(ascii: "8")   // the hex digit is 8 or more: '8', '9', 'a'..'f'
            if high != (c >= 65 && c <= 70) { return true }
        }
        return false
    }

    /// Read an address as spec/addresses.md section 3 says; `chain` names the chain (--chain). A node's name (ZNK_) reads as the
    /// node's own account, type 17: `parseAccount` refuses it. What is refused is refused: there is no second reading.
    public static func parse(_ text: String, chain: String = "") throws -> ParsedAddress {
        let a = text.trimmingCharacters(in: CharacterSet(charactersIn: " \t\r\n"))
        let hint: String? = chain.isEmpty ? nil : chains[chain.lowercased()]   // a name that is no chain's is no hint
        let zoobcHint = hint == "zbc" || hint == "zbs"
        if (hint == nil || zoobcHint) && looksZbc(a) {
            let prefix = String(decoding: significant(a).prefix(3), as: UTF8.self)
            if prefix == "ZTX" { throw Invalid(message: "ZTX_ is a transaction id, not an account") }
            if prefix == "ZBG" { throw Invalid(message: "ZBG_ is a gateway's machine key, not an account: pay its owner's ZBC_ address") }
            if prefix == "ZBR" { throw Invalid(message: "ZBR_ is a relay's machine key, not an account: pay its owner's ZBC_ address") }
            if !["ZBC", "ZBQ", "ZBS", "ZNK"].contains(prefix) { throw Invalid(message: "the prefix \(prefix)_ names no account (accounts are ZBC_ and ZBQ_, datasets ZBS_, node keys ZNK_)") }
            if prefix == "ZNK" {
                let p = try hinted(a, hint)
                return p.type == AccountType.zoobc ? ParsedAddress(type: AccountType.node, payload: p.payload, display: a) : p
            }
        }
        if hexN(a, 64) {
            if hint == "zbc" { return ParsedAddress(type: AccountType.zoobc, payload: Enc.unhex(a)!, display: a) }
            if hint == nil {
                throw Invalid(message: "64 hex characters are a key or a hash, not an address: write the ZBC_ form, or say the chain is ZooBC to pay the account of that key")
            }
        }
        if (hint == nil || hint == "eth") && a.unicodeScalars.count == 42 && (a.hasPrefix("0x") || a.hasPrefix("0X")) && hexN(String(a.dropFirst(2)), 40) && eip55Fails(String(a.dropFirst(2))) {
            throw Invalid(message: "the Ethereum address is in mixed case, so it carries an EIP-55 checksum, and the checksum does not match: a character is wrong")
        }
        return try hinted(a, hint)
    }

    /// Why `parseAccount` refuses a node's name.
    public static let nodeName = "this is a node's name, not an account: name its owner's ZBC_ account"
    /// The node's own words for the two places of an envelope where a node's account may not stand (addresses.md 3).
    public static let nodeReceivesNothing = "a node's own account (type 17) receives nothing: name its owner's account"
    public static let nodeApprovesNoEscrow = "a node's own account (type 17) approves no escrow"
    static func nodeRefusal(_ role: String) -> String {
        switch role {
        case "recipient", "new_recipient", "receiver", "proposed_sender": return nodeReceivesNothing
        case "approver": return nodeApprovesNoEscrow
        default: return nodeName
        }
    }
    static func isNodeName(_ text: String) -> Bool { significant(text).starts(with: Array("ZNK".utf8)) }
    /// Whether typed account bytes are a node's own account (type 17).
    public static func isNodeAccount(_ account: [UInt8]) -> Bool { account.count >= 4 && Array(account[0..<4]) == LE.i32(AccountType.node) }

    /// `parse` for text that names an account to pay, to approve or to write into a body: refuses a node's name (ZNK_).
    /// `parse` reads such a name as the node's own account (type 17), which receives nothing: the chain refuses a transfer to it
    /// (spec/node-keys.md 5, addresses.md 3). `role`: the parameter it is for; a recipient and an escrow approver are refused in
    /// the node's own words. Throws `Invalid` with `node` set for a node, without it for any other text that is no account.
    public static func parseAccount(_ text: String, chain: String = "", role: String = "") throws -> ParsedAddress {
        if isNodeName(text) { throw Invalid(message: nodeRefusal(role), node: true) }
        let p = try parse(text, chain: chain)
        if p.type == AccountType.node { throw Invalid(message: nodeRefusal(role), node: true) }
        return p
    }

    /// A registry key parameter: 64 hex (optionally 0x) or a ZNK_/ZBG_/ZBR_ text address; 32 bytes. An account's address is none.
    public static func parseKey32(_ text: String) throws -> [UInt8] {
        let u = Array(text.unicodeScalars)
        if u.count == 66 && u[3] == "_" {
            let prefix = String(String.UnicodeScalarView(u[0..<3])).uppercased()
            guard ["ZNK", "ZBG", "ZBR"].contains(prefix) else { throw Invalid(message: "a registry key is a ZNK_, ZBG_ or ZBR_ address or 64 hex characters, not a \(prefix)_ address") }
            guard let d = decode(text) else { throw Invalid(message: "invalid address checksum") }
            return d.1
        }
        var h = text; if h.hasPrefix("0x") || h.hasPrefix("0X") { h = String(h.dropFirst(2)) }
        guard Enc.isHex(h, 64), let b = Enc.unhex(h) else { throw Invalid(message: "key must be a 64-hex string or a ZNK_/ZBG_/ZBR_ address") }
        return b
    }
}
