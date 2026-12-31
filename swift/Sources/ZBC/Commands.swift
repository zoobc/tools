// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation

/// Ordered fields of an answer: a name is there once, and a new value of it keeps its place.
public enum Fields {
    public static func put(_ f: inout [(String, Any)], _ name: String, _ value: Any) {
        if let i = f.firstIndex(where: { $0.0 == name }) { f[i].1 = value } else { f.append((name, value)) }
    }
    public static func merge(_ f: inout [(String, Any)], _ more: [(String, Any)]) { for (k, v) in more { put(&f, k, v) } }
    public static func get(_ f: [(String, Any)], _ name: String) -> Any? { f.first(where: { $0.0 == name })?.1 }
    public static func has(_ f: [(String, Any)], _ name: String) -> Bool { f.contains(where: { $0.0 == name }) }
    public static func drop(_ f: inout [(String, Any)], _ name: String) { f.removeAll { $0.0 == name } }
    public static func putText(_ f: inout [(String, String)], _ name: String, _ value: String) {
        if let i = f.firstIndex(where: { $0.0 == name }) { f[i].1 = value } else { f.append((name, value)) }
    }
    public static func of(_ j: JSON) -> [(String, Any)] { (j.members ?? []).map { ($0.key, $0.value as Any) } }
}

/// The commands of spec/commands.md whose body, recipient or answer a table row cannot say.
///
/// `build` makes one transaction's parts; what a node has to say first is asked through the Client given, and offline (no
/// Client) nothing is asked. The refusals are those of the C++ tools, with their words.
public enum Commands {
    public static let setupAccountDataset: UInt32 = 3, removeAccountDataset: UInt32 = 259

    /// One transaction's parts. `fee`: what is paid when the caller gave no fee; nil = the default fee. `feeTimes`: the default
    /// fee is paid so many times (one per line, payment or voucher).
    public struct Built {
        public var type: UInt32, recipient: [UInt8], body: [UInt8]
        public var extra: [(String, Any)]
        public var escrow: Escrow?
        public var fee: Int64?
        public var feeTimes: Int64
        public init(_ type: UInt32, _ recipient: [UInt8], _ body: [UInt8], _ extra: [(String, Any)] = [], escrow: Escrow? = nil, fee: Int64? = nil, feeTimes: Int64 = 1) {
            self.type = type; self.recipient = recipient; self.body = body; self.extra = extra; self.escrow = escrow; self.fee = fee; self.feeTimes = feeTimes
        }
    }

    // ---- what several commands share

    /// The typed account of an address in any form; a node's name and anything else are a usage error.
    static func account(_ text: String, _ chain: String, _ refusal: String, role: String = "") throws -> [UInt8] {
        do { return try Address.parseAccount(text, chain: chain, role: role).bytes }
        catch let e as Address.Invalid { throw ToolError.usage(e.node ? e.message : refusal) }
    }

    static func whole(_ text: String, _ name: String, least: Int64 = 0, most: Int64 = Int64.max) throws -> Int64 {
        let n = try Body.parseInteger(text, kind: "int64", name: name)
        if text.hasPrefix("-") && least >= 0 { throw ToolError.usage("\(name) must not be negative, got: \(text)") }   // the minus, not the value: -0 too
        if n < least || n > most { throw ToolError.usage("\(name) must be between \(least) and \(most)") }
        return n
    }

    static func str8(_ b: [UInt8]) -> [UInt8] { [UInt8(b.count)] + b }
    static func str16(_ b: [UInt8]) -> [UInt8] { LE.u16(b.count) + b }
    static func str32(_ b: [UInt8]) -> [UInt8] { LE.u32(UInt32(b.count)) + b }
    static func printable(_ s: String) -> Bool { s.unicodeScalars.allSatisfy { $0.value >= 0x20 && $0.value <= 0x7e } }
    static func lowerHex(_ s: String) -> Bool { s.utf8.allSatisfy { ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) } }
    static func isEntry(_ s: String) -> Bool { s.utf8.count == 64 && lowerHex(s) }
    static func noAnswer(_ about: String) -> ToolError { ToolError(ExitCode.internalError, "the node's answer about the \(about) is not the expected JSON") }

    /// The fee a node names for a claim (4.2) or a reply (5): the first of `members` its answer holds, a whole number a fee can be.
    /// Anything else is no answer, and nothing is signed with it.
    static func namedFee(_ answer: JSON, _ members: [String], about: String) throws -> Int64 {
        guard let fee = members.lazy.compactMap({ answer[$0] }).first?.int64, fee >= 0 else { throw noAnswer(about) }
        return fee
    }

    /// The rows of one page of a list: objects whose members are of these kinds (null, or not there: no rows).
    static func answeredRows(_ page: JSON, _ name: String, _ kinds: [(name: String, kind: JSON.Kind)]) throws -> [JSON] {
        guard let given = page[name], !given.isNull else { return [] }
        guard let rows = given.array, rows.allSatisfy({ $0.hasKinds(kinds) }) else { throw noAnswer("list") }
        return rows
    }

    /// The account a node's answer names as the holder of a list, in hex, of 1 to 255 bytes (its length is one byte in the entry's
    /// hash). An entry made for another holder does nothing and looks as if it did.
    static func answeredHolder(_ named: JSON?) throws -> [UInt8] {
        guard let h = named?.string, let b = Enc.unhex(h), b.count >= 1, b.count <= 255 else { throw noAnswer("list") }
        return b
    }

    static func needGenesis(_ ctx: SigningContext, _ words: String) throws -> [UInt8] {
        guard ctx.version == 2, ctx.genesisHash.count == 32 else { throw ToolError.usage(words) }
        return ctx.genesisHash
    }

    // ---- small checks of generic commands (spec/commands.md 1)

    /// What a row does not say: an order's expiry lies ahead, an on-chain path begins with /, a spending limit has its window.
    public static func checkValues(_ command: String, _ params: [String: String], timestamp: Int64) throws {
        if ["swap-create", "order-place", "place-stop-order"].contains(command) {
            let expiry = Int64(params["expiry"] ?? "") ?? 0
            let market = command == "order-place" && (Int64(params["flags"] ?? "") ?? 0) & 1 == 1   // a market order never rests: its expiry does nothing
            if expiry != 0 && expiry <= timestamp && !market {
                throw ToolError.usage("expiry \(expiry) is not after the transaction's time \(timestamp): it is a Unix time in seconds (for example now + 3600), 0 = until cancelled")
            }
        }
        if ["dfs-create-file", "dfs-update-file", "dfs-delete-file"].contains(command) && (params["path"] ?? "").utf8.first != UInt8(ascii: "/") {
            throw ToolError.usage("path must start with /")
        }
        if command == "set-member-permissions" && (Int64(params["spend_limit"] ?? "") ?? 0) > 0 && (Int64(params["period_blocks"] ?? "") ?? 0) == 0 {
            throw ToolError.usage("period_blocks is required with a spend_limit")
        }
    }

    // ---- batches from a file (3)

    public static let batchMax: [String: Int] = ["send-zbc-batch": 25, "transfer-token-batch": 32]
    public static let batchMaxLines = 10000

    public struct BatchAction {
        public let line: Int, token: Int64, recipient: [UInt8], amount: Int64
    }

    /// A spreadsheet puts double quotes around a field: one pair is taken off.
    private static func unquoted(_ f: ArraySlice<Unicode.Scalar>) -> String {
        var view = String.UnicodeScalarView()
        view.append(contentsOf: f.count > 1 && f.first == "\"" && f.last == "\"" ? f.dropFirst().dropLast() : f)
        return String(view)
    }

    /// A blank parts two fields: a private key with a blank in it (pasted from a wrapped line) is two of them, each too short to be
    /// known as one. True when the line holds a run of 48 or more hex characters that only its blanks and tabs break.
    private static func blankBreaksAKey(_ line: ArraySlice<Unicode.Scalar>) -> Bool {
        Typed.longestHexRun(line.filter { $0 != " " && $0 != "\t" }) > Typed.longestHexRun(Array(line))
    }

    /// Every line of the file, checked: a bad line is a usage error that names it, and nothing is sent. A line counts as typed:
    /// what may be a key in it, in whatever column, is not repeated. A list saved by a spreadsheet is read as it is: a byte-order
    /// mark at the start of the file is dropped, and a pair of double quotes around a field.
    public static func readBatch(_ command: String, name: String, content: [UInt8], chain: String = "") throws -> [BatchAction] {
        let tokens = command == "transfer-token-batch"
        var acts: [BatchAction] = []
        let form = "expected " + (tokens ? "token_id,recipient,amount" : "recipient,amount")
        let text = Array(String(decoding: content.starts(with: [0xef, 0xbb, 0xbf]) ? content.dropFirst(3) : content[...], as: UTF8.self).unicodeScalars)
        var n = 0
        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            n += 1
            var u = rawLine
            if u.last == "\r" { u = u.dropLast() }
            while let f = u.first, f == " " || f == "\t" { u = u.dropFirst() }
            if u.isEmpty || u.first == "#" { continue }
            var view = String.UnicodeScalarView(); view.append(contentsOf: u)
            let line = String(view)
            Typed.note(line)
            let f = u.split(whereSeparator: { $0 == "," || $0 == "\t" || $0 == " " }).map(unquoted)
            do {
                if f.count != (tokens ? 3 : 2) { throw ToolError.usage("\(form) (\(f.count) fields given)") }
                let token = tokens ? try Body.parseInteger(f[0], kind: "int64", name: "token_id") : 0
                if tokens && token == 0 { throw ToolError.usage("token_id 0 is ZBC: use send-zbc-batch") }
                let to = tokens ? f[1] : f[0]
                let recipient = try account(to, chain, "invalid recipient " + to, role: "recipient")
                let amount = try whole(f[f.count - 1], "amount")
                if amount <= 0 { throw ToolError.usage("amount must be > 0") }
                acts.append(BatchAction(line: n, token: token, recipient: recipient, amount: amount))
            } catch let e as ToolError {
                // asked only of a line that is refused: an Ethereum address, a blank and a long amount are such a run too, and are paid
                let why = blankBreaksAKey(u)
                    ? form + "; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key"
                    : Typed.withoutKeys(e.message)
                throw ToolError.usage("\(name) line \(n): \(why)")
            }
            if acts.count > batchMaxLines { throw ToolError.usage("\(name): more than \(batchMaxLines) lines; split the file") }
        }
        if acts.isEmpty { throw ToolError.usage("\(name): no \(tokens ? "transfers" : "payments") in the file") }
        return acts
    }

    public static func batchBody(_ command: String, _ acts: [BatchAction]) -> [UInt8] {
        var out = LE.u16(acts.count)
        for a in acts {
            if command == "transfer-token-batch" { out += LE.i64(a.token) }
            out += str8(a.recipient); out += LE.i64(a.amount)
        }
        return out
    }

    // ---- vouchers (4)

    public static let voucherMinAmount: Int64 = 10000000
    public static let voucherCreate: UInt32 = 63, voucherClaim: UInt32 = 64

    /// A voucher's QR text. Whoever holds it can claim the voucher: it is a private key.
    public static func voucherQr(genesisHash: [UInt8], seed: [UInt8]) -> String {
        "ZBCV1:\(Enc.hex(Array(genesisHash.prefix(4)))):\(Enc.hex(seed))".uppercased()
    }

    /// (the first 8 hex digits of the voucher's chain, the claim key's seed); a usage error that repeats nothing of the text.
    public static func parseVoucherQr(_ text: String) throws -> (prefix: String, seed: [UInt8]) {
        let u = Array(text.lowercased().utf8)   // 6 + 8 + 1 + 64 = 79 characters
        guard u.count == 79, Array(u[0..<6]) == Array("zbcv1:".utf8), u[14] == UInt8(ascii: ":") else { throw ToolError.usage(notAVoucher) }
        let a = String(decoding: u[6..<14], as: UTF8.self), b = String(decoding: u[15..<79], as: UTF8.self)
        guard lowerHex(a), lowerHex(b), let seed = Enc.unhex(b) else { throw ToolError.usage(notAVoucher) }
        return (a, seed)
    }
    static let notAVoucher = "not a voucher's QR text (ZBCV1:<8 hex>:<64 hex>)"

    /// `entries`: each voucher's claim key (32 bytes, public) and amount.
    public static func voucherCreateBody(lifetimeBlocks: UInt32, tokenId: Int64, entries: [(key: [UInt8], amount: Int64)]) -> [UInt8] {
        var out: [UInt8] = LE.u32(lifetimeBlocks)
        out += LE.u16(entries.count)
        if tokenId != 0 { out += LE.i64(tokenId) }
        for e in entries { out += e.key; out += LE.i64(e.amount) }
        return out
    }

    public static func checkVoucherAmount(_ amount: Int64, tokenId: Int64) throws {
        if tokenId != 0 && amount <= 0 { throw ToolError.usage("amount: a token voucher holds at least one step of its token") }
        if tokenId == 0 && amount < voucherMinAmount { throw ToolError.usage("amount: a voucher holds at least \(voucherMinAmount) units (0.1 ZBC)") }
    }

    static let voucherKinds: [(name: String, kind: JSON.Kind)] = [("create_tx_id", .text), ("status", .text), ("why_not", .text), ("claimable", .truth), ("blocks_left", .whole), ("amount", .whole),
                                                                   ("claim_yield", .whole)]

    /// The vouchers under a claim key a claim can be sent for now, in the node's order (open ones come first).
    public static func openVouchers(_ client: Client, claimKey: [UInt8], createTxId: String = "") throws -> [JSON] {
        var found: [JSON] = []
        var why = "", listed = 0, cursor = ""
        for _ in 0..<100 {
            let (status, j) = try client.getJson("/api/v1/vouchers/\(Enc.hex(claimKey))?limit=1000\(cursor.isEmpty ? "" : "&cursor=" + cursor)")
            if status == 404 { throw ToolError(ExitCode.notFound, "no voucher is held under this claim key (never made, or finished and forgotten)") }
            if status != 200 { throw ToolError(status >= 500 ? ExitCode.nodeBusy : ExitCode.rejected, "the node answered HTTP \(status) for the voucher") }
            guard let page = j, let vouchers = page["vouchers"]?.array else { throw noAnswer("voucher") }
            var pastOpen = false
            for c in vouchers {   // also one that is passed over: what is no voucher makes the list no answer
                guard c.hasKinds(voucherKinds), let id = c["create_tx_id"]?.string, (try? Body.parseInteger(id, kind: "int64", name: "create_tx_id")) != nil else { throw noAnswer("voucher") }
                listed += 1
                if !(c["status"]?.string == "open" && (c["blocks_left"]?.int64 ?? 0) > 0) { pastOpen = true }
                if !createTxId.isEmpty && id != createTxId { continue }
                if c["claimable"]?.bool == true { found.append(c) }
                else if why.isEmpty {
                    if let w = c["why_not"], w.isSet { why = w.text } else if let s = c["status"], s.isSet { why = s.text } else { why = "not claimable" }
                }
            }
            guard let next = page["next_cursor"]?.string, !(createTxId.isEmpty ? pastOpen : !found.isEmpty) else { break }
            cursor = next
            guard cursor.utf8.allSatisfy({ ($0 >= 48 && $0 <= 57) || ($0 >= 97 && $0 <= 102) || $0 == UInt8(ascii: ".") || $0 == UInt8(ascii: "-") }) else {
                throw ToolError(ExitCode.internalError, "the node's page cursor is not the expected text")
            }
        }
        if found.isEmpty {
            if !createTxId.isEmpty { throw ToolError(ExitCode.rejected, "the voucher cannot be claimed now: " + (why.isEmpty ? "no voucher of that creation under this key" : why)) }
            throw ToolError(ExitCode.rejected, "no voucher under this claim key can be claimed now (\(listed) listed\(why.isEmpty ? "" : "; the first: " + why))")
        }
        return found
    }

    // ---- sender lists and blocking lines (10, 11)

    /// The hash that stands for `sender` on the lists of `holder`, on one chain only.
    public static func senderEntry(genesisHash: [UInt8], holder: [UInt8], sender: [UInt8]) -> [UInt8] {
        SHA3.hash256(Array("ZBC-SENDERS-1".utf8), genesisHash, str8(holder), str8(sender))
    }

    static let entryNeedsChain = "an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)"

    /// Whose list the key writes: --holder, else the node's answer for the key's account (its group for a member), else its own.
    public static func listHolder(_ v: [String: String], _ sender: KeyPair, chain: String, client: Client?) throws -> [UInt8] {
        if let h = v["--holder"] { return try account(h, chain, "--holder is not an address") }
        guard let c = client else { return sender.accountBytes }
        let me = Enc.hex(sender.accountBytes)
        let answer = try c.getOrThrow("/api/v1/sender-list/entry?holder=\(me)&sender=\(me)")
        return answer.has("list_holder") ? try answeredHolder(answer["list_holder"]) : sender.accountBytes
    }

    private static func senderList(_ command: String, _ v: [String: String], _ sender: KeyPair, _ ctx: SigningContext, _ chain: String, _ client: Client?) throws -> Built {
        if command == "sender-list-mode" {
            let mode = v["mode"] ?? ""
            guard ["accept", "refuse", "off"].contains(mode) else { throw ToolError.usage("the mode is accept, refuse or off") }
            let off = mode == "off"
            var body: [UInt8] = str32(Array("senders:mode".utf8))
            body += str32(off ? [UInt8]() : Array(mode.utf8))
            return Built(off ? removeAccountDataset : setupAccountDataset, [], body, [("property", "senders:mode"), ("mode", mode)])
        }
        let which = v["list"] ?? "", who = v["sender"] ?? ""
        guard which == "accept" || which == "refuse" else { throw ToolError.usage("the list is accept or refuse") }
        var extra: [(String, Any)] = [("list", which)]
        let entry: String
        if command == "sender-list-remove" && isEntry(who) { entry = who }
        else {
            let acct = try account(who, chain, "not an address (any format the chain holds), nor a 64-hex entry: " + who)
            let holder = try listHolder(v, sender, chain: chain, client: client)
            entry = Enc.hex(senderEntry(genesisHash: try needGenesis(ctx, entryNeedsChain), holder: holder, sender: acct))
            extra.append(("holder", Enc.hex(holder)))
        }
        let prop = "senders:\(which):\(entry)"
        extra.append(("entry", entry)); extra.append(("property", prop))
        return Built(command == "sender-list-add" ? setupAccountDataset : removeAccountDataset, [], str32(Array(prop.utf8)) + str32([]), extra)
    }

    public static let blockKinds = ["everything", "funds", "tokens", "messages", "games", "trading", "records", "escrows", "requests", "nodes", "bridge", "governance"]
    public static let blockMaxLines = 32
    public static let setBlockLines: UInt32 = 66

    private static func blockLines(_ command: String, _ v: [String: String], _ sender: KeyPair, _ ctx: SigningContext, _ chain: String, _ client: Client?) throws -> Built {
        let setting = command == "block-set"
        var holder: [UInt8]? = nil
        var lines: [(op: UInt8, kind: UInt8, code: UInt8, entry: [UInt8])] = []
        var about: [Any] = []
        for part in (v["lines"] ?? "").split(separator: ",", omittingEmptySubsequences: false).map(String.init) {
            var w = part.unicodeScalars.split(whereSeparator: { $0.properties.isWhitespace }).map { String($0) }
            if w.isEmpty { continue }
            let op: UInt8, opName: String
            if setting {
                guard w.count == 3, w[0] == "block" || w[0] == "allow" else { throw ToolError.usage("a line is \"block|allow <kind|everything> <everybody|me|address>\": " + part) }
                op = w[0] == "block" ? 1 : 2; opName = w[0]
                w.removeFirst()
            } else {
                guard w.count == 2 else { throw ToolError.usage("a removal is \"<kind|everything> <everybody|me|address|64-hex entry>\": " + part) }
                op = 0; opName = "remove"
            }
            let kindName = w[0], who = w[1]
            guard let kind = blockKinds.firstIndex(of: kindName) else {
                throw ToolError.usage("the kind is everything, funds, tokens, messages, games, trading, records, escrows, requests, nodes, bridge or governance: " + kindName)
            }
            var code: UInt8 = 2, entry: [UInt8] = [], text = ""
            if who == "everybody" { code = 0; text = "*" }
            else if who == "me" { code = 1; text = "me" }
            else if !setting && isEntry(who) { entry = Enc.unhex(who)! }
            else {
                let acct = try account(who, chain, "not everybody, me, an address (any format the chain holds)\(setting ? "" : " nor a 64-hex entry"): \(who)")
                if holder == nil { holder = try listHolder(v, sender, chain: chain, client: client) }
                entry = senderEntry(genesisHash: try needGenesis(ctx, entryNeedsChain), holder: holder!, sender: acct)
            }
            about.append([("op", opName), ("kind", kindName), ("property", "block:\(kindName):\(text.isEmpty ? Enc.hex(entry) : text)")] as [(String, Any)])
            lines.append((op, UInt8(kind), code, entry))
        }
        func refuse(_ why: String) -> ToolError { ToolError.usage("SetBlockLines: \(why) (rule block_lines)") }
        guard lines.count >= 1 && lines.count <= blockMaxLines else { throw refuse("a body carries 1 to \(blockMaxLines) lines, not \(lines.count)") }
        for (i, l) in lines.enumerated() {
            if l.code == 1 && l.kind == 0 { throw refuse("line \(i): an account cannot block itself from sending everything") }
            if l.code == 1 && l.op == 2 { throw refuse("line \(i): a line about the account's own sending only blocks") }
            if lines[..<i].contains(where: { $0.kind == l.kind && $0.code == l.code && $0.entry == l.entry }) { throw refuse("line \(i): the body already names this line") }
        }
        var body: [UInt8] = [UInt8(lines.count)]
        for l in lines { body.append(l.op); body.append(l.kind); body.append(l.code); body += l.entry }
        return Built(setBlockLines, [], body, [("lines", about)], feeTimes: Int64(lines.count))
    }

    // ---- escrow requests (6)

    public static let declineReasonMax = 512

    private static func typed(_ who: [UInt8]) -> [UInt8] { who.count == 32 ? [0, 0, 0, 0] + who : who }   // a bare legacy key is the ZBC account with that key
    private static func hexOf(_ value: JSON?) -> [UInt8] {
        guard let s = value?.string, Enc.isHex(s), let b = Enc.unhex(s) else { return [] }
        return b
    }

    /// The other side of a decline, read from the node: an open request's row, else the sender of the transaction named.
    private static func counterparty(_ client: Client, _ targetId: Int64, _ target: String, _ me: [UInt8]) throws -> [UInt8] {
        let ask = target == "escrow"
            ? "name the counterparty as the 5th argument: the address of the escrowed transaction's sender (or '-' to leave it empty: it is then not told)"
            : "name the counterparty as the 5th argument: the requester's address, the account that sent escrow request \(targetId) (its requester_address on "
                + "/api/v1/escrow_requests?address=<you>), or '-' to leave it empty: it is then not told"
        if target == "request" {
            let (status, j) = try client.getJson("/api/v1/escrow_requests?address=" + Enc.hex(me), quiet: true)
            if status == 200, let rows = j?["escrow_requests"]?.array {
                for row in rows where row.isObject && row["id_str"]?.string == String(targetId) && typed(hexOf(row["requester_address"])).count == 36 {
                    return typed(hexOf(row["requester_address"]))
                }
            }
        }
        let (status, j) = try client.getJson("/api/v1/transactions/\(targetId)", quiet: true)
        if status == 0 { throw ToolError.usage("cannot reach the node at \(client.api) to read \(target) \(targetId) (who to tell): \(ask)") }
        if status != 200 {
            throw ToolError.usage("the node lists no open escrow request \(targetId) of yours and answered HTTP \(status) for its transaction (a node keeps a transaction for about a day): \(ask)")
        }
        guard let t = j, t.isObject, t.has("sender_account_address"), !(target == "request" && t["transaction_type"]?.int64 != 260) else {
            throw ToolError.usage("transaction \(targetId) on the node is not \(target == "escrow" ? "an escrowed transaction" : "an escrow request"): \(ask)")
        }
        let who = typed(hexOf(t["sender_account_address"]))
        if who.count != 36 { throw ToolError.usage("the node's transaction \(targetId) names no sender: \(ask)") }
        return who
    }

    private static func refusesEscrow(_ client: Client, _ who: [UInt8]) throws -> Bool {
        let (status, j) = try client.getJson("/api/v1/accounts/" + Enc.hex(who), quiet: true)
        guard status == 200, let a = j, a.isObject, let policy = a["transact_policy"]?.int64 else { return false }
        return (policy >> 5) & 1 == 1
    }

    private static func decline(_ v: [String: String], _ sender: KeyPair, _ chain: String, _ client: Client?) throws -> Built {
        let targetId = try Body.parseInteger(v["target_id"] ?? "", kind: "int64", name: "target_id")
        let reason = Array((v["reason"] ?? "").utf8), target = (v["target"] ?? "").isEmpty ? "request" : v["target"]!, who = v["counterparty"] ?? ""
        guard target == "request" || target == "escrow" else { throw ToolError.usage("target must be 'request' or 'escrow'") }
        if reason.count > declineReasonMax { throw ToolError.usage("reason is longer than \(declineReasonMax) bytes") }
        var body: [UInt8] = LE.i64(targetId)
        body += str16(reason)
        if target == "escrow" { body.append(1) }
        var recipient: [UInt8] = [], note = ""
        if who == "-" { note = "left empty on purpose: the other side is not told" }
        else if !who.isEmpty { recipient = try account(who, chain, "invalid counterparty address", role: "recipient") }
        else if let c = client {
            recipient = try counterparty(c, targetId, target, sender.accountBytes)
            if try refusesEscrow(c, recipient) {
                note = "left empty: \(Enc.hex(recipient)) refuses escrow transactions (its transact policy, bit 5), and a decline naming it would be refused"
                recipient = []
            }
        } else { note = "--offline: the other side is not told; name it as the counterparty to tell it" }
        var extra: [(String, Any)] = [("target_id", String(targetId)), ("target", target), ("recipient", Enc.hex(recipient))]
        if !note.isEmpty { extra.append(("recipient_note", note)) }
        return Built(516, recipient, body, extra)
    }

    private static func fundRequest(_ v: [String: String], _ sender: KeyPair, _ client: Client?, _ escrowGiven: Bool) throws -> Built {
        let requestId = try Body.parseInteger(v["request_id"] ?? "", kind: "int64", name: "request_id"), me = sender.address
        if escrowGiven { throw ToolError.usage("--escrow-* options are not used: the request fixes the escrow terms") }
        let route = "/api/v1/escrow_requests?address=" + me
        var rows: [JSON]
        if let name = v["--request"] {   // the node's answer, or one row of it, saved to a file
            guard let data = Files.read(name) else { throw ToolError.usage("--request: cannot read " + name) }
            var j = JSON.parse(data)
            if let o = j, o.isObject, !o.has("escrow_requests") { j = .object([(key: "escrow_requests", value: .array([o]))]) }
            else if let a = j?.array { j = .object([(key: "escrow_requests", value: .array(a))]) }
            guard let list = j?["escrow_requests"]?.array else { throw ToolError.usage("--request: \(name) holds no escrow request (GET \(route))") }
            rows = list
        } else if let c = client {
            let (status, j) = try c.getJson(route)
            if status != 200 { throw ToolError(status >= 500 ? ExitCode.nodeBusy : ExitCode.rejected, "the node answered HTTP \(status) for the escrow requests") }
            guard let list = j?["escrow_requests"]?.array else { throw ToolError(ExitCode.internalError, "unexpected escrow_requests answer from the node") }
            rows = list
        } else {
            throw ToolError.usage("fund-escrow-request --offline: the request's terms come from a node; pass --request <file> holding its answer to GET \(route) (or run it without --offline)")
        }
        guard let row = rows.first(where: { $0.isObject && $0["id_str"]?.string == String(requestId) }) else {
            throw ToolError(ExitCode.notFound, "no escrow request \(requestId) names \(me) as the payer")
        }
        let incomplete = ToolError(ExitCode.internalError, "the node's escrow request \(requestId) is incomplete")
        guard row.hasKinds([("status_name", .text), ("requester_address", .text), ("approver_address", .text), ("proposed_amount", .whole), ("commission", .whole), ("timeout", .whole),
                            ("instruction_hex", .text), ("instruction", .text)]) else { throw incomplete }
        if row["status_name"]?.string != "pending" {
            throw ToolError(ExitCode.rejected, "escrow request \(requestId) is \(row["status_name"]?.string ?? ""), not pending")
        }
        let requester = typed(hexOf(row["requester_address"])), approver = hexOf(row["approver_address"])
        let commission = row["commission"]?.int64 ?? 0, timeout = row["timeout"]?.int64 ?? 0
        guard !requester.isEmpty, !approver.isEmpty, let amount = row["proposed_amount"]?.int64, amount > 0, commission >= 0, timeout >= 0 else { throw incomplete }
        var instruction = row["instruction"]?.string ?? ""
        if let h = row["instruction_hex"]?.string, !h.isEmpty {   // a payload cannot carry bytes that are no UTF-8
            guard let b = Enc.unhex(h), let text = Enc.text(b) else { throw incomplete }
            instruction = text
        }
        let escrow = Escrow(approver: "", commission: commission, timeout: timeout, instruction: instruction, approverBytes: approver, escrowRequestId: requestId)
        return Built(Transaction.sendZBC, requester, LE.i64(amount),
                     [("escrow_request_id", String(requestId)), ("amount", amount), ("requester", row["requester_address"] ?? JSON.null)], escrow: escrow)
    }

    // ---- an escrow approved by a fact (7)

    private static func escrowFact(_ v: [String: String], _ chain: String) throws -> Built {
        func refuse(_ why: String) -> ToolError { ToolError.usage("ApproveEscrowWhen: " + why) }
        guard let escrowHash = Enc.unhex(v["escrow_hash"] ?? ""), escrowHash.count == 32 else { throw ToolError.usage("escrow_hash must be 64 hex characters (32 bytes)") }
        let until = try Body.parseInteger(v["until_height"] ?? "", kind: "uint32", name: "until_height")
        let fact = v["fact"] ?? "", a = v["a"] ?? "", b = v["b"] ?? "", c = v["c"] ?? "", d = v["d"] ?? ""
        var code: UInt8 = 0, fields: [UInt8] = [], height: Int64 = 0, least: Int64 = 0
        switch fact {
        case "height":
            code = 1; height = try whole(a, "height", most: Int64(UInt32.max)); fields = LE.u32(UInt32(height))
        case "event": code = 2
        case "app":
            code = 3
            fields = LE.i64(try Body.parseInteger(a, kind: "int64", name: "app_id"))
            let winner: [UInt8] = b.isEmpty ? [] : try account(b, chain, "invalid winner")
            fields += str8(winner)
        case "payment":
            code = 4; fields = LE.i64(try Body.parseInteger(a, kind: "int64", name: "token_id"))   // of two parts that are wrong the earlier one is named
            least = try whole(b, "b")
            fields += LE.i64(least); fields += str8(try account(c, chain, "invalid payer")); fields += str8(try account(d, chain, "invalid payee"))
        case "escrow":
            code = 5
            guard Enc.isHex(a, 64) else { throw ToolError.usage("the other escrow's hash must be 64 hex characters") }
            fields = Enc.unhex(a)!
        default: throw ToolError.usage("fact must be height, event, app, payment or escrow")
        }
        if until == 0 { throw refuse("until_height is the last block the trigger waits in, above 0") }
        if fact == "height" && height == 0 { throw refuse("fact 1 names a height above 0") }
        if fact == "event" {
            let eventId = Array(a.utf8), value = Array(b.utf8)
            guard eventId.count >= 1 && eventId.count <= 128 else { throw refuse("fact 2: the event id is 1 to 128 bytes") }
            if value.count > 128 { throw refuse("fact 2: the value is at most 128 bytes") }
            guard printable(a) && printable(b) else { throw refuse("fact 2: the event id and the value are printable ASCII (0x20-0x7e)") }
            fields = str8(eventId) + str8(value)
        }
        if fact == "payment" && least == 0 { throw refuse("fact 4: the payment's least amount is above 0") }
        if fact == "escrow" && fields == escrowHash { throw refuse("fact 5 names another escrow, not this one") }
        var body: [UInt8] = escrowHash
        body += LE.u32(UInt32(until)); body.append(code); body += fields
        return Built(68, [], body, [("escrow_hash", v["escrow_hash"] ?? ""), ("until_height", until), ("fact", fact), ("body_hex", Enc.hex(body))])
    }

    // ---- an outside source (8)

    private static func isLabel(_ s: Substring) -> Bool {
        let u = Array(s.utf8)
        func alnum(_ c: UInt8) -> Bool { (c >= 48 && c <= 57) || (c >= 97 && c <= 122) }
        guard u.count >= 1, u.count <= 63, s.unicodeScalars.count == u.count, alnum(u[0]), alnum(u[u.count - 1]) else { return false }
        return u.allSatisfy { alnum($0) || $0 == UInt8(ascii: "-") }
    }

    /// The host a source's URL names, or "" when the URL is not one the chain takes.
    public static func sourceHost(_ url: String) -> String {
        guard url.hasPrefix("https://") else { return "" }
        let rest = Array(url.unicodeScalars.dropFirst(8))
        let slash = rest.firstIndex(of: "/") ?? rest.count
        var hv = String.UnicodeScalarView(); hv.append(contentsOf: rest[..<slash])
        let host = String(hv), path = slash < rest.count ? rest[(slash + 1)...] : []
        let labels = host.split(separator: ".", omittingEmptySubsequences: false)
        guard rest[..<slash].count <= 253, labels.count >= 2, labels.allSatisfy(isLabel), !labels[labels.count - 1].utf8.allSatisfy({ $0 >= 48 && $0 <= 57 }) else { return "" }
        return path.contains(where: { !($0.value > 0x20 && $0.value <= 0x7e) || $0 == "#" || $0 == "\\" }) ? "" : host
    }

    private static func outsideSource(_ v: [String: String]) throws -> Built {
        func refuse(_ why: String) -> ToolError { ToolError.usage("DeclareSource: " + why) }
        let url = v["url"] ?? "", pointer = v["pointer"] ?? "", form = v["form"] ?? ""
        let first = try Body.parseInteger(v["first_height"] ?? "", kind: "uint32", name: "first_height")
        let interval = try Body.parseInteger(v["interval"] ?? "", kind: "uint32", name: "interval")
        let rounds = try Body.parseInteger(v["rounds"] ?? "", kind: "uint32", name: "rounds")
        if rounds > 65535 { throw ToolError.usage("rounds must be between 1 and 1000") }
        let decimals = try Body.parseInteger((v["decimals"] ?? "").isEmpty ? "0" : v["decimals"]!, kind: "uint8", name: "decimals")
        guard form == "number" || form == "text" else { throw ToolError.usage("form must be number or text") }
        guard url.utf8.count >= 1 && url.utf8.count <= 256 else { throw refuse("the URL is 1 to 256 bytes") }
        if sourceHost(url).isEmpty {
            throw refuse("the URL is https:// and a host name (lower-case letters, digits, '-', '.'; two labels or more, the last not all digits; no IP address, "
                         + "no port, no user part), then nothing or a path from '/' of printable ASCII without space or '#'")
        }
        if pointer.utf8.count > 128 { throw refuse("the JSON pointer is at most 128 bytes") }
        if !printable(pointer) || (!pointer.isEmpty && !pointer.hasPrefix("/")) { throw refuse("the JSON pointer is empty (the whole document) or begins with '/', in printable ASCII") }
        guard rounds >= 1 && rounds <= 1000 else { throw refuse("rounds is 1 to 1000") }
        if first == 0 { throw refuse("the first round's height is above 0") }
        if rounds == 1 && interval != 0 { throw refuse("one round has interval 0") }
        if rounds > 1 && interval < 4 { throw refuse("the rounds are at least 4 blocks apart") }
        if first + interval * (rounds - 1) > 0xFFFFFFFF { throw refuse("the last round's height does not fit 4 bytes") }
        if form == "number" && decimals > 18 { throw refuse("a number is rounded to 0 to 18 decimals") }
        if form == "text" && decimals != 0 { throw refuse("a text source has decimals 0") }
        var body: [UInt8] = str16(Array(url.utf8))
        body += str8(Array(pointer.utf8)); body += LE.u32(UInt32(first)); body += LE.u32(UInt32(interval)); body += LE.u16(Int(rounds))
        body.append(form == "number" ? 0 : 1); body.append(UInt8(decimals))
        return Built(69, [], body, [("url", url), ("pointer", pointer), ("first_height", first), ("interval", interval), ("rounds", rounds), ("form", form),
                                    ("decimals", decimals), ("body_hex", Enc.hex(body))])
    }

    // ---- account groups (9)

    public static let groupConsent: [String: (who: String, tag: String, type: UInt32)] = [
        "link-account": ("member", "ZBC-GROUP-LINK", 55), "transfer-group-control": ("new_controller", "ZBC-GROUP-CONTROL", 58)]

    /// What the address that joins a group, or takes its control, signs.
    public static func groupConsentDigest(tag: String, genesisHash: [UInt8], controller: [UInt8], second: [UInt8], validUntilHeight: UInt32, linkSeq: UInt32) -> [UInt8] {
        SHA3.hash256(Array(tag.utf8), genesisHash, str8(controller), str8(second), LE.u32(validUntilHeight), LE.u32(linkSeq))
    }

    private static func groupConsentBody(_ command: String, _ v: [String: String], _ sender: KeyPair, _ ctx: SigningContext) throws -> Built {
        let g = groupConsent[command]!
        let keyText = v[g.who + "_privkey"] ?? ""
        guard Enc.isHex(keyText, 64), let other = try? KeyPair(hex: keyText) else { throw ToolError.usage("\(g.who)_privkey must be 64 hex characters (a 32-byte private key)") }
        let until = UInt32(try Body.parseInteger(v["valid_until_height"] ?? "", kind: "uint32", name: "valid_until_height"))
        let seq = UInt32(try Body.parseInteger((v["link_seq"] ?? "").isEmpty ? "0" : v["link_seq"]!, kind: "uint32", name: "link_seq"))
        let genesis = try needGenesis(ctx, "a group consent is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")
        let signature = other.sign(groupConsentDigest(tag: g.tag, genesisHash: genesis, controller: sender.accountBytes, second: other.accountBytes, validUntilHeight: until, linkSeq: seq))
        var body: [UInt8] = [1]
        body += str8(other.accountBytes); body += LE.u32(until); body += LE.u32(seq); body.append(0); body += str16(signature)
        return Built(g.type, [], body, [(g.who, other.address), ("valid_until_height", Int64(until)), ("link_seq", Int64(seq))])
    }

    // ---- the rest

    public static let policyCategories = ["payments", "apps", "tokens", "exchange", "data", "escrow", "node", "bridge", "governance"]

    private static func transactPolicy(_ v: [String: String]) throws -> Built {
        var mask = 0, refused: [Any] = []
        for part in (v["categories"] ?? "").split(separator: ",", omittingEmptySubsequences: false) {
            let c = part.trimmingCharacters(in: CharacterSet(charactersIn: " \t"))
            if c.isEmpty || c == "none" || c == "0" { continue }
            guard let i = policyCategories.firstIndex(of: c) else { throw ToolError.usage("unknown category '\(c)' (\(policyCategories.joined(separator: ",")))") }
            mask |= 1 << i
            refused.append(c)
        }
        return Built(50, [], LE.u16(mask), [("mask", mask), ("refused", refused)])
    }

    private static func allowanceReply(_ v: [String: String], _ client: Client?, _ messageBytes: Int, _ feeGiven: Bool) throws -> Built {
        let offer = try Body.parseInteger(v["offer_tx_id"] ?? "", kind: "int64", name: "offer_tx_id")
        guard let c = client else { throw ToolError.usage("allowance-reply asks the node for the allowance; it does not run --offline") }
        let (status, j) = try c.getJson("/api/v1/allowances/\(offer)?message_bytes=\(messageBytes)")
        if status == 404 { throw ToolError(ExitCode.notFound, "no reply allowance of this offer (never offered, or finished and forgotten)") }
        if status != 200 { throw ToolError(status >= 500 ? ExitCode.nodeBusy : ExitCode.rejected, "the node answered HTTP \(status) for the allowance") }
        guard let a = j, a.hasKinds([("giver", .text), ("can_reply", .truth), ("why_not", .text), ("left", .whole), ("replies_left", .whole)]), !hexOf(a["giver"]).isEmpty else { throw noAnswer("allowance") }
        if a["can_reply"]?.bool != true {
            let why = a["why_not"]?.string ?? ""
            throw ToolError(ExitCode.rejected, "the allowance cannot pay a reply now: " + (why.isEmpty ? "unknown" : why))
        }
        let zero = JSON.number("0")
        let extra: [(String, Any)] = [("offer_tx_id", String(offer)), ("left", a["left"] ?? zero), ("replies_left", a["replies_left"] ?? zero)]
        return Built(71, hexOf(a["giver"]), LE.i64(offer), extra, fee: feeGiven ? nil : try namedFee(a, ["reply_minimum_fee"], about: "allowance"))   // a fee the caller gave stands: the node's is not looked at
    }

    /// The labels of `custom` this builds. batch, voucher_create and voucher_claim have their own run (Cli).
    public static let custom = ["send_message", "sender_list", "block_lines", "transact_policy", "decline", "fund_escrow_request", "escrow_fact", "outside_source", "group_consent", "allowance_reply"]

    /// The parts of one transaction whose description has a `custom` label of `custom`. `client` nil: nothing is asked of a node.
    public static func build(_ def: TxDef, _ v: [String: String], sender: KeyPair, ctx: SigningContext, chain: String = "", client: Client? = nil,
                             messageBytes: Int = 0, escrowGiven: Bool = false, feeGiven: Bool = false) throws -> Built {
        switch def.custom ?? "" {
        case "send_message":
            if messageBytes == 0 { throw ToolError.usage("send-message carries only its message: give --message <text> (--encrypt seals it to the recipient)") }
            return Built(0, try account(v["recipient"] ?? "", chain, "invalid recipient address: " + Typed.shown(v["recipient"] ?? ""), role: "recipient"), [])
        case "sender_list": return try senderList(def.command, v, sender, ctx, chain, client)
        case "block_lines": return try blockLines(def.command, v, sender, ctx, chain, client)
        case "transact_policy": return try transactPolicy(v)
        case "decline": return try decline(v, sender, chain, client)
        case "fund_escrow_request": return try fundRequest(v, sender, client, escrowGiven)
        case "escrow_fact": return try escrowFact(v, chain)
        case "outside_source": return try outsideSource(v)
        case "group_consent": return try groupConsentBody(def.command, v, sender, ctx)
        case "allowance_reply": return try allowanceReply(v, client, messageBytes, feeGiven)
        default: throw ToolError.internalError("no builder for " + def.command)
        }
    }
}
