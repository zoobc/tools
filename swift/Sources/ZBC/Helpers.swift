// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation

/// The files a command names: files of this machine, opened as that and as nothing else.
enum Files {
    /// The whole file, or nil when it cannot be read. A name with a NUL in it (a JSON text can hold one) names no file: the system
    /// would open the one whose name ends there. A pipe is read too (a FIFO, /dev/stdin, the shell's <(...)), which FileManager does
    /// not do on Linux.
    static func read(_ path: String) -> [UInt8]? {
        if path.utf8.contains(0) { return nil }
        let fd = open(path, O_RDONLY | O_CLOEXEC)
        if fd < 0 { return nil }
        defer { close(fd) }
        var all: [UInt8] = [], piece = [UInt8](repeating: 0, count: 65536)
        while true {
            let n = Foundation.read(fd, &piece, piece.count)
            if n == 0 { return all }
            if n > 0 { all += piece[..<n] } else if errno != EINTR { return nil }   // a folder ends here
        }
    }
}

/// The commands that send no transaction (spec/helpers.json; what each does: spec/commands.md 12).
public enum Helpers {
    /// The exit code, the JSON answer, the text of --verbose.
    public typealias Answer = (code: Int, out: [(String, Any)], text: String)

    private static func two(_ v: [String: String], _ a: String, _ b: String, _ chain: String) throws -> ([UInt8], [UInt8]) {
        (try Commands.account(v[a] ?? "", chain, "not an address: " + (v[a] ?? "")), try Commands.account(v[b] ?? "", chain, "not an address: " + (v[b] ?? "")))
    }
    private static func pretty(_ out: [(String, Any)]) -> String { JSONText.encode(out, indent: 2) + "\n" }
    private static func word(_ j: JSON?) -> String { j?.text ?? "" }

    private static func entry(_ command: String, _ ctx: SigningContext, _ holder: [UInt8], _ sender: [UInt8]) throws -> Answer {
        let genesis = try Commands.needGenesis(ctx, Commands.entryNeedsChain)
        let entry = Enc.hex(Commands.senderEntry(genesisHash: genesis, holder: holder, sender: sender))
        var out: [(String, Any)] = [("holder", Enc.hex(holder)), ("sender", Enc.hex(sender)), ("genesis_hash", Enc.hex(genesis)), ("entry", entry)]
        if command == "block-entry" {
            out.append(("property", "block:funds:" + entry))
            return (ExitCode.ok, out, "Entry:    \(entry)\nProperty: block:<kind>:\(entry)\n")
        }
        out.append(("accept_property", "senders:accept:" + entry)); out.append(("refuse_property", "senders:refuse:" + entry))
        return (ExitCode.ok, out, "Entry:   \(entry)\nAccept:  senders:accept:\(entry)\nRefuse:  senders:refuse:\(entry)\n")
    }

    private static func check(_ command: String, _ v: [String: String], _ client: Client, _ chain: String) throws -> Answer {
        let (recipient, sender) = try two(v, "recipient", "sender", chain)
        if command == "sender-list-check" {
            let j = try client.getOrThrow("/api/v1/accounts/\(Enc.hex(recipient))/sender-list/check?sender=\(Enc.hex(sender))")
            let ok = j["accepted"]?.bool == true
            return (ok ? ExitCode.ok : ExitCode.rejected, Fields.of(j), "\(ok ? "ACCEPTED" : "REFUSED") (\(word(j["mode"]))): \(word(j["reason"]))\n")
        }
        let kind = (v["type"] ?? "").isEmpty ? "1" : v["type"]!
        guard Body.digitsOnly(kind) else { throw ToolError.usage("the type is a transaction type number") }
        let j = try client.getOrThrow("/api/v1/accounts/\(Enc.hex(recipient))/block-lines/check?sender=\(Enc.hex(sender))&type=\(kind)")
        let blocked = j["blocked"]?.bool == true
        return (blocked ? ExitCode.rejected : ExitCode.ok, Fields.of(j), "\(blocked ? "BLOCKED: " : "ARRIVES: ")\(word(j["reason"]))\n")
    }

    private static func show(_ command: String, _ v: [String: String], _ client: Client, _ context: () throws -> SigningContext, _ chain: String) throws -> Answer {
        let lists = command == "sender-list-show"
        let account = try Commands.account(v["account"] ?? "", chain, "not an address: " + (v["account"] ?? ""))
        let route = lists ? "sender-list?limit=2001" : "block-lines?limit=2000", member = lists ? "entries" : "lines"
        var rows: [JSON] = []
        var out: [(String, Any)] = []
        var after = ""
        for _ in 0..<10 {
            let page = try client.getOrThrow("/api/v1/accounts/\(Enc.hex(account))/\(route)\(after.isEmpty ? "" : "&after=" + after)")
            rows += try Commands.answeredRows(page, member, lists ? [("list", .text), ("entry", .text)] : [("action", .text), ("kind", .text), ("who", .text)])
            if out.isEmpty { out = Fields.of(page) }
            guard let next = page["next"]?.string else { break }
            after = next
        }
        Fields.put(&out, member, rows.map { $0 as Any })
        Fields.drop(&out, "next")
        if let file = v["--test"] {
            let genesis = try Commands.needGenesis(try context(), Commands.entryNeedsChain)
            guard let data = Files.read(file) else { throw ToolError.usage("--test: cannot read " + file) }
            // by code points: a line end of two characters (CR LF) is one Character, which a split of the String would not see
            let addresses = Array(String(decoding: data, as: UTF8.self).unicodeScalars).split(separator: "\n", omittingEmptySubsequences: false).map { line -> String in
                var view = String.UnicodeScalarView(); view.append(contentsOf: line)
                return String(view).trimmingCharacters(in: CharacterSet(charactersIn: " \t\r"))
            }
            let holder = try Commands.answeredHolder(Fields.get(out, "holder") as? JSON)
            var tested: [Any] = []
            for text in addresses where !text.isEmpty && !text.hasPrefix("#") {
                guard let a = try? Address.parseAccount(text, chain: chain) else {
                    tested.append([("address", text), ("error", "not an address")] as [(String, Any)])
                    continue
                }
                let entry = Enc.hex(Commands.senderEntry(genesisHash: genesis, holder: holder, sender: a.bytes))
                var row: [(String, Any)] = [("address", text), ("entry", entry)]
                if lists {
                    let on = rows.filter { $0["entry"]?.string == entry }.map { $0["list"]?.string }
                    row.append(("on_accept_list", on.contains("accept"))); row.append(("on_refuse_list", on.contains(where: { $0 != "accept" })))
                } else {
                    row.append(("lines", rows.filter { $0["who"]?.string == entry }.map { "\(word($0["action"])) \(word($0["kind"]))" as Any }))
                }
                tested.append(row)
            }
            Fields.put(&out, "tested", tested)
        }
        return (ExitCode.ok, out, pretty(out))
    }

    private static func storageDuty(_ v: [String: String], _ client: Client) throws -> Answer {
        var node = v["node"] ?? ""
        if let named = v["--node"] {
            if !node.isEmpty && node != named { throw ToolError.usage("the node is named twice (an argument and --node)") }
            node = named
        }
        if node.hasPrefix("ZNK_") {
            do { node = Enc.hex(try Address.parseKey32(node)) } catch let e as Address.Invalid { throw ToolError.usage("--node: \(e.message)") }
        }
        if !node.isEmpty && !Body.digitsOnly(node) && !Enc.isHex(node, 64) { throw ToolError.usage("--node must be a node id, its ZNK_ name or its key hash (64 hex): " + node) }
        let j = try client.getOrThrow("/api/v1/storage/duty" + (node.isEmpty ? "" : "?node=" + node))
        let out = Fields.of(j)
        return (ExitCode.ok, out, pretty(out))
    }

    public static let cancelAtAGateway = "this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080"

    /// What the sender of a pending transaction signs to have one node drop it.
    public static func cancelPendingDigest(genesisHash: [UInt8], transactionHash: [UInt8], timestamp: Int64) -> [UInt8] {
        SHA3.hash256(Array("ZBC-CANCEL-v2".utf8), genesisHash, transactionHash, LE.i64(timestamp))
    }

    private static func cancelPending(_ v: [String: String], _ client: Client, _ context: () throws -> SigningContext, _ offline: Bool, _ timestamp: Int64) throws -> Answer {
        guard Enc.isHex(v["sender_privkey"] ?? "", 64), let kp = try? KeyPair(hex: v["sender_privkey"] ?? "") else { throw ToolError.usage("sender_privkey must be 64 hex characters (a 32-byte private key)") }
        guard Enc.isHex(v["transaction_hash"] ?? "", 64) else { throw ToolError.usage("transaction hash must be 64 hex characters") }
        if offline {
            throw ToolError.usage("cancel-pending asks a node to drop a transaction it holds, so it does not run --offline: run it without --offline, against the node that holds the transaction")
        }
        let genesis = try Commands.needGenesis(try context(), "the cancel request is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")
        let txHash = v["transaction_hash"]!.lowercased()
        let digest = cancelPendingDigest(genesisHash: genesis, transactionHash: Enc.unhex(txHash)!, timestamp: timestamp)
        let signature = kp.sign(digest)
        let r = try client.cancelPending(txHash, signature: signature, timestamp: timestamp)
        let code = r.status == 200 ? ExitCode.ok : r.status == 404 ? ExitCode.notFound : r.status == 403 ? ExitCode.verifyFailed : r.status >= 500 ? ExitCode.nodeBusy : ExitCode.rejected
        var out: [(String, Any)] = r.json?.isObject == true ? Fields.of(r.json!) : [("raw", r.body)]
        Fields.merge(&out, [("http_code", r.status), ("timestamp", timestamp), ("digest", Enc.hex(digest)), ("signature", Enc.hex(signature))])
        if r.status == 405 { Fields.put(&out, "hint", cancelAtAGateway) }   // a gateway: the way out is named, in the answer and for a person on standard error
        return (code, out, "Signed at: \(timestamp)\nDigest:    \(Enc.hex(digest))\n\(JSONText.dumps(r.body))\n")
    }

    private static func registrationProof(_ v: [String: String], _ context: () throws -> SigningContext) throws -> Answer {
        let kind = v["kind"] ?? ""
        guard kind == "gateway" || kind == "relay" else { throw ToolError.usage("kind must be gateway or relay, got \"\(kind)\"") }
        let owner: ParsedAddress
        do { owner = try Address.parseAccount(v["owner"] ?? "") } catch let e as Address.Invalid { throw ToolError.usage("owner: \(e.message)") }
        let domain = v["domain"] ?? "", url = v["url"] ?? ""
        var gateway = v["gateway_key"] ?? ""
        guard domain.utf8.count >= 1 && domain.utf8.count <= 256 else { throw ToolError.usage("domain length must be 1-256") }
        guard url.utf8.count >= 1 && url.utf8.count <= 1024 else { throw ToolError.usage("url length must be 1-1024") }
        if kind == "gateway" && !gateway.isEmpty { throw ToolError.usage("a gateway's registration names no gateway key: leave gateway_key empty") }
        if kind == "relay" && gateway.isEmpty { throw ToolError.usage("a relay's registration names the gateway it serves: give gateway_key") }
        if kind == "relay" {
            do { gateway = Enc.hex(try Address.parseKey32(gateway)) } catch let e as Address.Invalid { throw ToolError.usage("gateway_key: \(e.message)") }
        }
        let keyText = v["registered_privkey"] ?? ""
        if keyText.isEmpty { throw ToolError.usage("the \(kind) key's private key signs the proof: set ZBC_REGISTERED_KEY or pass - to read it from stdin") }
        guard Enc.isHex(keyText, 64), let kp = try? KeyPair(hex: keyText) else { throw ToolError.usage("registered_privkey: Private key must be 64 hex characters (32 bytes)") }
        let genesis = try Commands.needGenesis(try context(), "the key proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1")
        var registration: [(String, Any)] = [("\(kind)_key", Enc.hex(kp.publicKey))]
        if kind == "relay" { registration.append(("gateway_key", gateway)) }
        registration.append(("domain", domain)); registration.append(("url", url))
        let def = Spec.command("register-" + kind)!
        let tag = Custom.registryKeyProof[def.command]!.tag
        var params: [String: String] = [:]
        for (k, x) in registration { params[k] = x as? String }
        let ctx = Body.Context(sender: kp)
        var body: [UInt8] = []
        for f in def.body where f.name != "key_proof" { body += try Body.encodeField(f, params, ctx) }
        let message = Custom.registryKeyProofMessage(tag: tag, genesisHash: genesis, senderAccount: owner.bytes, body: body)
        let proof = Enc.hex(kp.sign(message))
        registration.append(("key_proof", proof))
        let out: [(String, Any)] = [("success", true), ("kind", kind), ("tag", tag), ("genesis_hash", Enc.hex(genesis)), ("owner", owner.display), ("owner_account_hex", Enc.hex(owner.bytes)),
                                    ("registered_key", Enc.hex(kp.publicKey)), ("signed_message_bytes", message.count), ("proof", proof), ("registration", registration)]
        return (ExitCode.ok, out, "Key proof:    \(proof)\nRegistration: \(JSONText.dumps(registration))\n(the owner adds sender_privkey and sends it: zbc-cli register-\(kind) --json-input)\n")
    }

    // ---- the wallet's update notice

    public static let noticeFutureSlack: Int64 = 600, millisecondsFrom: Int64 = 100000000000

    /// An account as its 64-hex key, from ZBC_..., 64 hex or 72 hex; "" when it is none of those.
    private static func publisherKey(_ value: JSON?) -> String {
        guard let text = value?.string else { return "" }
        if text.hasPrefix("ZBC_") {
            guard let d = Address.decode(text), d.0 == "ZBC" else { return "" }
            return Enc.hex(d.1)
        }
        var h = text.lowercased()
        if h.unicodeScalars.count == 72 && h.hasPrefix("00000000") { h = String(h.dropFirst(8)) }
        return Enc.isHex(h, 64) ? h : ""
    }

    private static func httpsAddress(_ text: String) -> Bool {
        let u = Array(text.unicodeScalars)
        guard u.count <= 512, text.hasPrefix("https://"), u.allSatisfy({ $0.value > 0x20 && $0.value < 0x7f && !"\"'\\<>`".unicodeScalars.contains($0) }) else { return false }
        let rest = u[8...]
        let host = rest.prefix(while: { $0 != "/" && $0 != "?" && $0 != "#" })
        guard let first = rest.first, first != "/", first != ":", first != "@" else { return false }
        return !host.isEmpty && !host.contains("@")
    }

    /// ("ok", the notice's fields), ("none", why) or ("refused", why): the newest wallet.release the publisher set on itself.
    public static func checkWalletNotice(_ given: JSON?, publisher: String, now: Int64) -> (verdict: String, fields: [(String, Any)]) {
        func refused(_ why: String) -> (String, [(String, Any)]) { ("refused", [("reason", why)]) }
        let key = publisherKey(.string(publisher))
        if key.isEmpty { return refused("the publisher is not an account address") }
        var answer = given
        if let a = answer, a.isObject, a.has("found"), !a.has("datasets") {
            guard let found = a["found"]?.bool else { return refused("the node's answer is not one row") }
            if found && !(publisherKey(a["setter"]) == key && key == publisherKey(a["recipient"])) {
                let setter = a["setter"].flatMap { $0.isSet ? $0.text : nil } ?? ""
                return refused("the node answered a row the publisher did not set on itself (setter \(String(String.UnicodeScalarView(setter.unicodeScalars.prefix(16))))…): not the publisher's notice")
            }
            answer = .object([(key: "datasets", value: .array(found ? [a] : []))])
        }
        guard let rows = answer?["datasets"]?.array else { return refused("the node's answer holds no datasets list") }
        func valueOf(_ row: JSON) -> String { row["value"].map { JSONText.dumps($0) } ?? "\"\"" }
        var newest: JSON? = nil, newestHeight: Int64 = 0, tie = false, others = 0
        for row in rows {
            guard row.isObject, row["property"]?.string == "wallet.release" else { continue }
            if publisherKey(row["setter"]) != key { others += 1; continue }
            guard let height = row["height"]?.int64, height >= 0 else { continue }
            if newest == nil || height > newestHeight { newest = row; newestHeight = height; tie = false }
            else if height == newestHeight && valueOf(row) != valueOf(newest!) { tie = true }
        }
        guard let row = newest else {
            return ("none", [("reason", "no wallet.release set by the publisher" + (others > 0 ? " (\(others) row(s) set by other accounts ignored)" : ""))])
        }
        if tie { return refused("two different notices set at one height") }
        guard let n = (row["value"]?.string ?? (row.has("value") ? nil : "")).flatMap({ JSON.parse($0) }), n.isObject else { return refused("the notice is not a JSON object") }
        let version = n["version"]?.string ?? "\u{1}", sha256 = n["sha256"]?.string ?? "\u{1}", url = n["url"]?.string ?? "\u{1}", sig = n["sig"]?.string ?? "\u{1}"
        let vu = Array(version.utf8)
        func alnum(_ c: UInt8) -> Bool { (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122) }
        guard vu.count >= 1, vu.count <= 32, alnum(vu[0]), vu.allSatisfy({ alnum($0) || $0 == UInt8(ascii: ".") || $0 == UInt8(ascii: "_") || $0 == UInt8(ascii: "-") }) else {
            return refused("the notice's version is not a version")
        }
        guard Enc.isHex(sha256, 64) else { return refused("the notice's sha256 is not 64 hex") }
        guard httpsAddress(url) else { return refused("the notice's url is not an https address") }
        guard let published = n["published"]?.int64, published > 0 else { return refused("the notice's published is not a time") }
        if published >= millisecondsFrom { return refused("the notice's published time reads as milliseconds, not seconds") }
        if published > now + noticeFutureSlack { return refused("the notice is published \(published - now) s after this box's clock (more than 10 minutes ahead)") }
        guard Enc.isHex(sig, 128) else { return refused("the notice carries no signature") }
        let text = "ZBC-UPDATE-NOTICE-v1|\(version)|\(sha256.lowercased())|\(url)|\(published)"
        guard Ed25519.verify(Array(text.utf8), Enc.unhex(sig)!, Enc.unhex(key)!) else { return refused("the notice's signature is not the publisher's") }
        return ("ok", [("version", version), ("sha256", sha256.lowercased()), ("url", url), ("published", published), ("height", newestHeight)])
    }

    private static func verifyWalletNotice(_ v: [String: String]) throws -> Answer {
        let name = v["answer_file"] ?? ""
        guard let data = Files.read(name) else { throw ToolError.usage("cannot read the answer file " + name) }
        if data.count > 16 * 1024 * 1024 { throw ToolError.usage("the answer file is larger than 16 MiB") }
        let (verdict, fields) = checkWalletNotice(JSON.parse(data), publisher: v["publisher"] ?? "", now: Int64(Date().timeIntervalSince1970))
        let code = verdict == "ok" ? ExitCode.ok : verdict == "none" ? ExitCode.notFound : ExitCode.verifyFailed
        let out: [(String, Any)] = [("success", verdict == "ok"), ("verdict", verdict), ("exit_code", code), ("error_class", ExitCode.errorClass(code))] + fields
        func f(_ k: String) -> String { Fields.get(fields, k).map { "\($0)" } ?? "" }
        let line = verdict == "ok" ? "ok \(f("version")) \(f("sha256")) \(f("published")) \(f("height")) \(f("url"))" : verdict + " " + f("reason")
        return (code, out, line + "\n")
    }

    public static func run(_ command: String, _ v: [String: String], client: Client, context: () throws -> SigningContext, offline: Bool, chain: String, timestamp: Int64) throws -> Answer {
        switch command {
        case "sender-list-entry", "block-entry":
            let (holder, sender) = try two(v, "holder", "sender", chain)
            return try entry(command, try context(), holder, sender)
        case "registration-proof": return try registrationProof(v, context)
        case "verify-wallet-notice": return try verifyWalletNotice(v)
        case "cancel-pending": return try cancelPending(v, client, context, offline, timestamp)
        default: break
        }
        if offline { throw ToolError.usage(command + " reads the node; it does not run --offline") }
        switch command {
        case "sender-list-check", "block-check": return try check(command, v, client, chain)
        case "sender-list-show", "block-show": return try show(command, v, client, context, chain)
        case "storage-duty": return try storageDuty(v, client)
        default: throw ToolError.internalError("no such helper: " + command)
        }
    }
}
