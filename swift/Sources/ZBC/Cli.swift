// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation

/// zbc-cli: every transaction as a subcommand, the commands that send nothing, and sign-message, verify-message and
/// decrypt-message (spec/cli-contract.md).
public enum Cli {
    static let defaultFee: Int64 = 5_000_000

    /// Where a run reads and writes. `stdin` gives all of standard input; a secret given as `-` takes one line of it. `prompt`
    /// asks a person at a terminal for one line (the flag: a secret, of which nothing is shown while it is typed); without it the
    /// lines of `stdin` are taken. Both give nil for bytes that are no UTF-8: nothing is signed with other characters in their place.
    public struct Io {
        public var stdin: () -> String?
        public var stdout: (String) -> Void
        public var stderr: (String) -> Void
        public var env: (String) -> String?
        public var isTty: Bool
        public var prompt: ((String, Bool) -> String?)?
        public init(stdin: @escaping () -> String?, stdout: @escaping (String) -> Void, stderr: @escaping (String) -> Void, env: @escaping (String) -> String?, isTty: Bool,
                    prompt: ((String, Bool) -> String?)? = nil) {
            self.stdin = stdin; self.stdout = stdout; self.stderr = stderr; self.env = env; self.isTty = isTty; self.prompt = prompt
        }
    }

    /// Standard input, read once: all of it, or line after line. Lines are cut by code points: CR LF is one Character of a String.
    final class Input {
        private let read: () -> String?
        private var lines: [String]? = nil
        private var next = 0
        init(_ read: @escaping () -> String?) { self.read = read }
        private func load() throws {
            guard lines == nil else { return }
            guard let all = read() else { throw ToolError.usage("standard input is no UTF-8: nothing was signed") }
            lines = Array(all.unicodeScalars).split(separator: "\n", omittingEmptySubsequences: false).map { var v = String.UnicodeScalarView(); v.append(contentsOf: $0); return String(v) }
        }
        /// What is left of it.
        func rest() throws -> String { try load(); let r = lines![min(next, lines!.count)...].joined(separator: "\n"); next = lines!.count; return r }
        /// The next line, without its end; "" when there is none.
        func line() throws -> String { try load(); guard next < lines!.count else { return "" }; next += 1; return lines![next - 1] }
    }

    static let category: [String: String] = {
        var m: [String: String] = [:]
        func put(_ group: String, _ names: String) { for n in names.split(separator: " ") { m[String(n)] = group } }
        put("value", "send-zbc liquid-payment liquid-payment-stop send-zbc-batch send-message voucher-create voucher-claim voucher-extend allowance-offer allowance-reply")
        put("tokens", "transfer-token issue-token mint-token burn-token finance-token transfer-token-batch")
        put("exchange", "swap-create swap-accept swap-cancel market-create order-place order-cancel place-stop-order")
        put("apps", "app-create app-join app-move app-resign app-claim app-settle")
        put("storage", "store-file add-prepaid-storage dfs-create-file dfs-update-file dfs-delete-file fund-stored-file")
        put("node", "register-node update-node remove-node claim-node governance-vote queue-attendance storage-duty")
        put("gateway", "register-gateway unregister-gateway gateway-heartbeat archival-register archival-unregister register-relay relay-unregister registration-proof")
        put("governance", "register-release revoke-release release-authority-propose release-authority-accept")
        put("keys", "sign-message verify-message decrypt-message")
        put("account", "link-account unlink-account transfer-group-control set-member-permissions set-transact-policy set-split-policy sender-list-mode sender-list-add "
            + "sender-list-remove sender-list-show sender-list-check sender-list-entry block-set block-remove block-show block-check block-entry")
        return m
    }()

    static let messageCommands: [(String, String, [ParamDef])] = [
        ("sign-message", "Sign a message with a private key (ZBC-MSG-v2: bound to one chain, needs --genesis <hex> or a node)", [
            ParamDef(name: "sender_privkey", kind: "privkey", required: true, help: "Sender private key (64 hex)"),
            ParamDef(name: "message", kind: "string", required: true, help: "text to sign (hex bytes with --hex)")]),
        ("verify-message", "Verify a message signature against a ZBC_ address (ZBC-MSG-v2 with the chain genesis; v1 accepted until 2026-12-01)", [
            ParamDef(name: "address", kind: "string", required: true, help: "signer's ZBC_ address (or 64-hex public key)"),
            ParamDef(name: "message", kind: "string", required: true, help: "the signed text (hex bytes with --hex)"),
            ParamDef(name: "signature", kind: "string", required: true, help: "64-byte Ed25519 signature, 128 hex")]),
        ("decrypt-message", "Decrypt a transaction message sealed with --encrypt, with the recipient's private key (off-chain)", [
            ParamDef(name: "sender_privkey", kind: "privkey", required: true, help: "the recipient's private key (64 hex); '-' or omitted = ZBC_KEY"),
            ParamDef(name: "message_hex", kind: "string", required: true, help: "the transaction's message field as hex: ZBE1 then the sealed box")]),
    ]

    /// ZBC_KEY with one positional short and a 64-hex first positional: a typed key with a later argument missing would
    /// shift into the recipient (or the body) and be published on chain, so the tool refuses (cli-contract.md section 1).
    static let keyGivenTwice = "ZBC_KEY is set and the first argument looks like a private key: give the key one way"
    /// Options that belong to single commands: a description lists the ones it takes in `options`, any other command refuses them.
    static let commandFlags = ["--private"]
    static let commandOptions = ["--allow", "--holder", "--request", "--qr-file", "--create-tx-id", "--test", "--node"]
    static let voucherOnTheCommandLine = "voucher_qr is a private key: it is never given on the command line, where the process list and the shell history show it; set "
        + "ZBC_VOUCHER (and give @env, or nothing, in its place), pass - to read it from stdin, or give it in --json-input"
    /// The environment's values this tool reads count as typed (cli-contract.md 4). ZBC_KEY and the other variables that are the
    /// place FOR a secret are not among them: nothing prints those.
    static let typedVariables = ["ZBC_API", "ZBC_TIMEOUT", "ZOOBC_GENESIS_HASH"]
    /// --timeout bounds each wait on the node, and no wait is longer than a day (cli-contract.md 2).
    static let timeoutMost: Int64 = 86400
    static let proofNotChecked = "the proof's ML-DSA-44 signature was not checked here: check the line with the C++ zbc-cli before sending"
    static func ruleOff(_ name: String) -> String {
        "this tool builds the form of rule \(name) in force (the chains of 0.7.2): --rule \(name)=off asks for the form before it, which it does not build; nothing was signed"
    }
    static let newKeyNotNamed = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, or unset the variable to change the stake only"
    static let offlineNeedsGenesis = "--offline needs --genesis <hex|v1> (or ZOOBC_GENESIS_HASH): nothing is asked of a node"

    static func commandOf(_ cmd: String) -> (String, [ParamDef], UInt32)? {
        if let m = messageCommands.first(where: { $0.0 == cmd }) { return (m.1, m.2, 0) }
        if let h = Spec.helper(cmd) { return (h.description, h.params, 0) }
        return Spec.command(cmd).map { ($0.description, $0.params, $0.type) }
    }

    /// The --escrow-* options, or the escrow object of --json-input, as they were given.
    struct EscrowGiven {
        var approver: String? = nil, commission: Int64? = nil, timeout: Int64? = nil, instruction: String? = nil
        var any: Bool { approver != nil || commission != nil || timeout != nil || instruction != nil }
    }

    struct Options {
        /// nil = not given: defaultFee, or 0 when a node's own account sends.
        var fee: Int64? = nil
        var feeGiven = false, apiGiven = false
        var api = "http://localhost:8080", timeout: Int64 = 20, genesis = "", jsonInput = false, verbose = false
        var message: String? = nil, encrypt = false, chain = "", escrow: Escrow? = nil, hex = false, offline = false, timestamp: Int64? = nil, token: String? = nil, help = false
        /// The parameter token_id was given as well, and is not empty.
        var tokenNamed = false
        /// --rule <name>=on|off, as given.
        var rules: [(String, Bool)] = []
        /// A command's own options (--private, --allow ...), in the order given: the description names them.
        var opts: [(String, String)] = []
    }

    /// Refuse a command option the command does not take, and a rule stated as off (cli-contract.md 9).
    static func checkCommandOptions(_ def: TxDef, _ o: Options) throws {
        for (name, _) in o.opts where !def.options.contains(String(name.dropFirst(2))) { throw ToolError.usage("\(name) does not apply to \(def.command)") }
        if let m = o.message, !m.isEmpty, !def.options.contains("message") { throw ToolError.usage("\(def.command) carries no message") }
        for (name, on) in o.rules where !on && def.rules.contains(name) { throw ToolError.usage(ruleOff(name)) }
    }

    static func out(_ io: Io, _ pairs: [(String, Any)]) { io.stdout(JSONText.encode(pairs, indent: 2) + "\n") }
    static func emitError(_ io: Io, _ e: ToolError, verbose: Bool) -> Int {
        // Every error leaves through here, so no sentence that quotes what it refuses need know of typed keys (cli-contract.md 4).
        if verbose { io.stderr("Error: \(Typed.withoutKeys(e.message))\n") }
        else { out(io, e.json.map { ($0.0, ($0.0 == "error" || $0.0 == "hint") && $0.1 is String ? Typed.withoutKeys($0.1 as! String) : $0.1) }) }
        return e.code
    }

    static func checkEscrow(_ e: EscrowGiven) throws -> Escrow {
        guard let approver = e.approver, !approver.isEmpty else { throw ToolError.usage("Escrow requires --escrow-approver") }
        do { _ = try Address.parseAccount(approver, role: "approver") }
        catch let x as Address.Invalid { throw ToolError.usage(x.node ? x.message : "invalid escrow approver: \(x.message)") }
        guard let timeout = e.timeout, timeout > 0 else { throw ToolError.usage("Escrow requires --escrow-timeout > 0") }
        if (e.commission ?? 0) < 0 { throw ToolError.usage("Escrow commission cannot be negative") }
        return Escrow(approver: approver, commission: e.commission ?? 0, timeout: timeout, instruction: e.instruction ?? "")
    }

    static func parseArgs(_ argv: [String], _ io: Io) throws -> ([String], Options) {
        var o = Options()
        if let a = io.env("ZBC_API"), !a.isEmpty { o.api = a }
        // anything else than 1 .. 86400 in digits is not used, without a word
        if let t = io.env("ZBC_TIMEOUT"), Body.digitsOnly(t), let n = Int64(t), n > 0, n <= timeoutMost { o.timeout = n }
        var positional: [String] = []
        var escrow = EscrowGiven()
        var i = 0
        func need(_ what: String = "") throws -> String { guard i + 1 < argv.count else { throw ToolError.usage("\(argv[i]) requires a value\(what)") }; return argv[i + 1] }
        func integer(_ s: String, _ what: String, _ name: String? = nil) throws -> Int64 {
            guard Body.digitsOnly(s, minus: true), let n = Int64(s) else { throw ToolError.usage(what) }
            if s.hasPrefix("-") { throw ToolError.usage("\(name ?? argv[i]) must not be negative, got: \(s)") }   // no number is negative (cli-contract.md 1)
            return n
        }
        while i < argv.count {
            let a = argv[i]
            switch a {
            case "-v", "--verbose": o.verbose = true
            case "--json": o.verbose = false
            case "--json-input": o.jsonInput = true
            case "--encrypt": o.encrypt = true
            case "--hex": o.hex = true
            case "--offline": o.offline = true
            case "-h", "--help": o.help = true
            case "--message": o.message = try need(); i += 1
            case "--fee": o.fee = try integer(try need(), "--fee must be a whole number of atomic units"); i += 1
            case "--api": o.api = try need(); o.apiGiven = true; i += 1
            case "--timeout", "--timeout-seconds":
                let v = try need(" (seconds)"); i += 1
                guard Body.digitsOnly(v) else { throw ToolError.usage("\(a) must be a whole number of seconds") }
                guard let n = Int64(v), n <= timeoutMost else { throw ToolError.usage("\(a) (seconds) is out of range (at most \(timeoutMost)), got: \(v)") }
                guard n > 0 else { throw ToolError.usage("\(a) must be > 0") }
                o.timeout = n
            case "--genesis": o.genesis = try need(); i += 1
            case "--chain": o.chain = try need(); i += 1
            case "--token": o.token = try need(); i += 1
            case "--rule":
                let v = try need(" (<name>=on|off)"); i += 1
                let parts = v.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false).map(String.init)
                let name = parts[0], state = parts.count > 1 ? parts[1] : ""
                guard !name.isEmpty, state == "on" || state == "off" else { throw ToolError.usage("--rule takes <name>=on or <name>=off") }
                if o.rules.contains(where: { $0.0 == name }) { throw ToolError.usage("--rule \(name) is given twice") }
                o.rules.append((name, state == "on"))
            case "--timestamp":
                let v = try need(" (Unix seconds)"); i += 1
                let n = try integer(v, "--timestamp must be a whole number of Unix seconds", "--timestamp (Unix seconds)")
                guard n > 0 else { throw ToolError.usage("--timestamp must be > 0") }
                o.timestamp = n
            case "--escrow-approver": escrow.approver = try need(); i += 1
            case "--escrow-commission": escrow.commission = try integer(try need(), "--escrow-commission must be a whole number of atomic units"); i += 1
            case "--escrow-timeout":
                escrow.timeout = try integer(try need(), "--escrow-timeout must be a Unix timestamp in seconds", "--escrow-timeout (a Unix timestamp in seconds)"); i += 1
            case "--escrow-instruction": escrow.instruction = try need(); i += 1
            default:
                if commandFlags.contains(a) { Fields.putText(&o.opts, a, ""); break }
                if commandOptions.contains(a) { Fields.putText(&o.opts, a, try need()); i += 1; break }
                let u = Array(a.unicodeScalars)
                if u.count > 1 && u[0] == "-" && !(u[1].properties.numericType == .decimal || u[1].properties.numericType == .digit || u[1] == ".") {
                    throw ToolError.usage("Unknown option: \(a)")
                }
                positional.append(a)
            }
            i += 1
        }
        if o.offline && o.genesis.isEmpty && (io.env("ZOOBC_GENESIS_HASH") ?? "").isEmpty { throw ToolError.usage(offlineNeedsGenesis) }
        if escrow.any { o.escrow = try checkEscrow(escrow) }
        return (positional, o)
    }

    /// A whole number of --json-input: a JSON integer, or a text of digits only. Never negative (cli-contract.md 7); no sign, no
    /// space, no fraction, no exponent, and no true or null read as a number.
    static func whole(_ value: JSON, _ field: String) throws -> Int64 {
        let s: String
        if value.isInteger, case .number(let t) = value { s = t.hasPrefix("-") && t.dropFirst().allSatisfy({ $0 == "0" }) ? "0" : t }
        else if let t = value.string { s = t }
        else { throw ToolError.usage("\(field) must be a whole number (a JSON integer or a text of digits), got: \(kind(value))") }
        if s.hasPrefix("-") && Body.digitsOnly(String(s.dropFirst())) { throw ToolError.usage("\(field) must not be negative, got: \(s)") }
        guard Body.digitsOnly(s), let n = Int64(s) else { throw ToolError.usage("\(field) must be a whole number (a JSON integer or a text of digits), got: \(Typed.shown(s))") }
        return n
    }

    /// A JSON value as one line of JSON: a whole number as its digits, another number at its value.
    static func written(_ value: JSON) -> String {
        if case .number(let t) = value {
            if value.isInteger { return t.hasPrefix("-") && t.dropFirst().allSatisfy({ $0 == "0" }) ? "0" : t }
            if let d = Double(t) { return "\(d)" }
        }
        return JSONText.dumps(value)
    }

    /// A value of the JSON in a refusal: its kind, or how it is written.
    static func kind(_ value: JSON) -> String {
        switch value {
        case .object: return "an object"
        case .array: return "a list"
        case .string: return "a text"
        default: return written(value)
        }
    }

    static let escrowParts = ["approver", "commission", "timeout", "instruction"]

    /// Every member of the object of --json-input is read or refused, never passed over (cli-contract.md 1): a payment whose "escrow"
    /// is a text must not go out without its escrow, nor what says "offline": "true" to a node. A parameter is a text or a whole
    /// number of 64 bits: a list, an object or a fraction is written differently by every JSON library, and one input is one
    /// transaction. The whole numbers among the options are read by `whole`.
    static func checkJson(_ j: JSON, _ params: [ParamDef]) throws {
        func fault(_ name: String, _ what: String, _ x: JSON) -> ToolError { ToolError.usage("\(name) must be \(what), got: \(kind(x))") }
        for (name, x) in j.members ?? [] {
            if params.contains(where: { $0.name == name }) {
                if x.string == nil && x.int64 == nil && x.uint64 == nil { throw fault(name, "a whole number or a text (in quotes)", x) }
                continue
            }
            switch name {
            case "offline", "hex", "verbose": if x.bool == nil { throw fault(name, "true or false", x) }
            case "api_url", "message": if x.string == nil { throw fault(name, "a text (in quotes)", x) }
            case "escrow":
                guard let parts = x.members else { throw fault(name, "an object with approver, commission, timeout and instruction", x) }
                for (part, y) in parts {
                    if !escrowParts.contains(part) { throw ToolError.usage("unknown field in the JSON: escrow.\(part)") }
                    if (part == "approver" || part == "instruction") && y.string == nil { throw fault("escrow." + part, "a text (in quotes)", y) }
                }
            case "fee", "timeout_seconds", "timestamp": break
            default: throw ToolError.usage("unknown field in the JSON: \(name) (an option such as --encrypt, --chain or --genesis is typed on the command line)")
            }
        }
    }

    /// Every text a JSON value holds, at whatever depth, with the names of its members.
    static func texts(_ value: JSON) -> [String] {
        if let s = value.string { return [s] }
        if let a = value.array { return a.flatMap(texts) }
        return (value.members ?? []).flatMap { [$0.key] + texts($0.value) }
    }

    /// One line of a person at a terminal, or of standard input. `secret`: nothing of it is shown while it is typed.
    static func ask(_ text: String, secret: Bool, _ io: Io, _ input: Input) throws -> String {
        guard io.isTty, let prompt = io.prompt else {
            if !secret { io.stdout(text) }
            return try input.line()
        }
        guard let got = prompt(text, secret) else { throw ToolError.usage("what was typed is no UTF-8: nothing was signed") }
        return got
    }

    static func isPlaceholder(_ s: String) -> Bool { s == "-" || s == "@env" || s == "env:ZBC_KEY" }

    /// The private keys besides the sender's: '-' is one line of standard input, '@env' or nothing the variable the description
    /// names (cli-contract.md 1), but for update-node's new key, which has to be named. So no key has to stand on the command
    /// line, where every user of the machine can read it.
    static func readSecrets(_ params: [ParamDef], _ values: inout [String: String], _ io: Io, _ input: Input) throws {
        for p in params {
            if p.name == "sender_privkey" || (p.kind != "privkey" && p.env == nil) { continue }
            let name = p.name, variable = p.env
            var v = values[name] ?? ""
            if v == "-" {
                v = try ask("\(p.help): ", secret: true, io, input).withoutBlanksAround
                if v.isEmpty { throw ToolError.usage("\(name) is '-' but nothing was read from standard input") }
            } else if v == "@env" {
                v = variable.flatMap { io.env($0) } ?? ""
                if v.isEmpty { throw ToolError.usage("\(name) is @env but \(variable.map { $0 + " is not set" } ?? "no variable holds it: pass - and give it on standard input")") }
            } else if v.isEmpty && name == "new_node_privkey" {   // a variable left in the environment must not make a stake update a key change
                if let x = variable, !(io.env(x) ?? "").isEmpty { throw ToolError.usage(newKeyNotNamed) }
            } else if v.isEmpty, let x = variable {
                v = io.env(x) ?? ""
                if v.isEmpty && p.required { throw ToolError.usage("\(name) is required: set \(x), pass - to give it on standard input, or use --json-input") }
            }
            values[name] = v
        }
    }

    static func resolveParams(_ params: [ParamDef], _ positional: [String], _ o: inout Options, _ io: Io, _ input: Input) throws -> [String: String] {
        var values: [String: String] = [:]
        let keyIsFirst = params.first?.name == "sender_privkey"
        let envKey = keyIsFirst ? (io.env("ZBC_KEY") ?? "") : ""
        if o.jsonInput {
            let text: String
            do { text = try input.rest().withoutBlanksAround } catch is ToolError { throw ToolError.usage("Invalid JSON input") }   // JSON is UTF-8
            Typed.note(text)
            if text.isEmpty { throw ToolError.usage("No JSON input received on stdin") }
            guard let j = JSON.parse(text), j.isObject else { throw ToolError.usage("Invalid JSON input") }
            Typed.note(texts(j))   // the values as read too: a key with a character written as \u0037 is no run of hex in the raw text
            try checkJson(j, params)
            for p in params {
                var v: String
                if let x = j[p.name] {
                    let said = x.string ?? written(x)
                    v = p.orDefault(said)
                    if p.name == "token_id" && !said.isEmpty { o.tokenNamed = true }
                }
                else if let d = p.default, !d.isEmpty { v = d }
                else if p.name == "sender_privkey" && !envKey.isEmpty { v = envKey }
                else if p.required && !(p.env.map { !(io.env($0) ?? "").isEmpty } ?? false) { throw ToolError.usage("Missing required field: \(p.name)") }
                else { v = "" }
                if keyIsFirst && p.name == "sender_privkey" && isPlaceholder(v) {
                    guard !envKey.isEmpty else { throw ToolError.usage("sender_privkey is '-' but ZBC_KEY is not set") }
                    v = envKey
                }
                values[p.name] = v
            }
            if let x = j["fee"] { o.fee = try whole(x, "fee") }
            if let x = j["timeout_seconds"] {
                let n = try whole(x, "timeout_seconds")
                guard n > 0 && n <= timeoutMost else { throw ToolError.usage("timeout_seconds must be 1 .. \(timeoutMost)") }
                o.timeout = n
            }
            if let x = j["timestamp"] {
                let n = try whole(x, "timestamp")
                guard n > 0 else { throw ToolError.usage("timestamp must be > 0") }
                o.timestamp = n
            }
            // what was typed stays: "offline": false never takes a typed --offline back
            if j["offline"]?.bool == true { o.offline = true }
            if j["hex"]?.bool == true { o.hex = true }
            if j["verbose"]?.bool == true { o.verbose = true }
            if let s = j["api_url"]?.string { o.api = s }
            // a parameter of the same name is that parameter: sign-message's message
            if !params.contains(where: { $0.name == "message" }), let s = j["message"]?.string { o.message = s }
            if let em = j["escrow"] {
                o.escrow = try checkEscrow(EscrowGiven(approver: em["approver"]?.string, commission: try em["commission"].map { try whole($0, "escrow.commission") },
                                                       timeout: try em["timeout"].map { try whole($0, "escrow.timeout") }, instruction: em["instruction"]?.string))
            }
            if o.offline && o.genesis.isEmpty && (io.env("ZOOBC_GENESIS_HASH") ?? "").isEmpty { throw ToolError.usage(offlineNeedsGenesis) }
            try readSecrets(params, &values, io, input)
            return values
        }
        if positional.isEmpty && io.isTty && o.verbose {
            for p in params {
                let prompt = "  \(p.help)\((p.default ?? "").isEmpty ? "" : " [\(p.default!)]"): "
                let secret = p.kind == "privkey" || p.kind == "voucher"
                var v = try ask(prompt, secret: secret, io, input).withoutBlanksAround
                if !secret { Typed.note(v) }
                if v.isEmpty { v = p.default ?? "" }
                if p.name == "sender_privkey" && (v.isEmpty || isPlaceholder(v)) { v = envKey }
                if p.required && v.isEmpty { throw ToolError.usage("Missing required argument: \(p.name)") }
                values[p.name] = v
            }
            return values
        }
        var pos = positional
        if keyIsFirst {
            let required = params.filter { $0.required && ($0.default ?? "").isEmpty }.count
            if let f = pos.first, isPlaceholder(f) {
                guard !envKey.isEmpty else { throw ToolError.usage("key argument is '-' but ZBC_KEY is not set") }
                pos[0] = envKey
            } else if !envKey.isEmpty && pos.count + 1 == required {
                if let f = pos.first, Enc.isHex(f, 64) || NodeKeys.isKeyText(f) { throw ToolError.usage(keyGivenTwice) }
                pos.insert(envKey, at: 0)
            }
        }
        for (i, p) in params.enumerated() {
            if i < pos.count {
                values[p.name] = p.orDefault(pos[i])
                if p.name == "token_id" && !pos[i].isEmpty { o.tokenNamed = true }
                if p.kind == "voucher" && !["", "-", "@env"].contains(pos[i]) { throw ToolError.usage(voucherOnTheCommandLine) }
            }
            else if let d = p.default, !d.isEmpty { values[p.name] = d }
            else if p.required { throw ToolError.usage("Missing required argument: \(p.name)\(i == 0 && keyIsFirst ? " (pass it, or set ZBC_KEY)" : "")") }
            else { values[p.name] = "" }
        }
        let extra = Array(pos.dropFirst(params.count))
        if extra.count > 2 {
            throw ToolError.usage("Unexpected extra argument \(Typed.shown(extra[2])): this command takes \(params.count) arguments, then optionally [fee] [api_url]")
        }
        if !extra.isEmpty && o.fee != nil {
            throw ToolError.usage("The fee is given twice (--fee and the positional \(Typed.shown(extra[0]))); give it once. If that value was meant as another field, this command "
                                  + "does not take it.")
        }
        if extra.count > 1 && o.apiGiven { throw ToolError.usage("The node URL is given twice (--api and the positional \(Typed.shown(extra[1]))); give it once.") }
        if !extra.isEmpty {
            guard Body.digitsOnly(extra[0]), let n = Int64(extra[0]) else {   // a negative one too
                throw ToolError.usage("Fee must be a whole number of atomic units, got \(Typed.shown(extra[0])). The API endpoint is passed with --api URL, not as a positional argument.")
            }
            o.fee = n
        }
        if extra.count > 1 { o.api = extra[1] }
        try readSecrets(params, &values, io, input)
        return values
    }

    static func pad(_ s: String, _ n: Int) -> String { s + String(repeating: " ", count: max(0, n - s.unicodeScalars.count)) }

    static func printList(_ io: Io) {
        let all = (Spec.commands.map { ($0.command, $0.description) } + messageCommands.map { ($0.0, $0.1) } + Spec.helpers.map { ($0.command, $0.description) }).sorted { $0.0 < $1.0 }
        var groups: [String: [String]] = [:]
        for (cmd, desc) in all { groups[category[cmd] ?? "other", default: []].append("  " + pad(cmd, 26) + desc) }
        var s = "ZooBC unified transaction CLI — \(all.count) commands.\n  Default: JSON in, JSON out.   --verbose: prompt each field + text output.\n  echo '{...}' | zbc-cli <cmd> --json-input     zbc-cli help <cmd>  (fields for one tx)\n\n"
        for g in ["value", "tokens", "exchange", "apps", "storage", "account", "node", "gateway", "governance", "keys", "other"] { if let lines = groups[g] { s += "[\(g)]\n" + lines.joined(separator: "\n") + "\n\n" } }
        s += "First param is the sender private key (or set ZBC_KEY and omit it / pass '-'); verify-message takes an address.\n`zbc-cli help <cmd>` shows a command's JSON fields; `zbc-cli <cmd> --help` the options, env vars and exit codes.\n"
        io.stdout(s)
    }

    static func printHelp(_ cmd: String, _ io: Io) -> Int {
        guard let found = commandOf(cmd) else { io.stderr("Unknown command: \(Typed.withoutKeys(cmd)) (try `zbc-cli list`)\n"); return ExitCode.usage }
        let (desc, params, type) = found
        var s = "\(cmd) — \(desc)  (tx type \(type))\nJSON fields (default: JSON in/out; --json-input reads them on stdin; positional order matches):\n"
        var sample: [(String, Any)] = []
        for p in params {
            s += "  " + pad(p.name, 18) + (p.required ? "(required) " : "(optional) ") + p.help + ((p.default ?? "").isEmpty ? "" : "  [default: \(p.default!)]") + "\n"
            sample.append((p.name, (p.default ?? "").isEmpty ? "..." : p.default!))
        }
        s += "Sample: \(JSONText.dumps(sample))\nRun with --verbose to be prompted for each field and get human-readable output.\n"
        io.stdout(s)
        return 0
    }

    static let usageText = """
    Options:
      -v, --verbose         Verbose output (default is JSON)
      --json-input          Read parameters from JSON on stdin
      --chain <name>        Read the recipient as this chain: zbc, btc, eth, sol, dot, ada, xrp, trx, xtz
      --message <text>      Optional transaction message
      --encrypt             Encrypt --message to the recipient (ZBC only)
      --genesis <hex|v1>    Sign for this chain (its genesis block hash) without asking the node; 'v1' = legacy unbound digest (transactions only: sign-message needs the hash). Default: ask --api.
      --escrow-approver <addr>   Escrow approver address
      --escrow-commission <n>    Escrow commission (atomic units)
      --escrow-timeout <n>       Escrow timeout as a FUTURE Unix timestamp (seconds)
      --escrow-instruction <s>   Escrow instruction
      --fee <n>             Transaction fee (default: 5000000 = 0.05 ZBC, or what the node says a long transaction costs; 0 for a node's typed key)
      --api <url>           API endpoint (default: $ZBC_API, else http://localhost:8080)
      --timeout <s>         Bound for each wait on the node, seconds: to connect, to send, for the next part of
                            its answer, 1 to 86400 (default: $ZBC_TIMEOUT, else 20; also --timeout-seconds). It is no bound for
                            the whole command, which makes several calls: the chain's identity, the price when no
                            --fee is given, the transaction itself. An answer is read up to 4 MiB.
      --hex                 sign-message/verify-message: the message is hex bytes, not text
      --offline             Build, sign and hash, print unsigned_bytes, digest, signature, transaction_bytes and transaction_hash, exit 0 without submitting. Needs --genesis.
      --timestamp <n>       Transaction timestamp, Unix seconds (default: now)

    Environment:
      ZBC_KEY               Sender private key (64 hex), used when the key argument is omitted or '-'
      ZBC_NODE_KEY          A node's private key, for a node_privkey given as '@env' (ZBC_NEW_NODE_KEY: new_node_privkey, only as '@env')
      ZBC_REGISTERED_KEY    The gateway's or relay's private key, for a gateway_privkey or relay_privkey given as '@env' or left out
                            ('-' reads any private key but the sender's from standard input, one line each)
      ZBC_API, ZBC_TIMEOUT  Defaults for --api and --timeout
      ZOOBC_GENESIS_HASH    Default for --genesis

    Exit codes:
      0 ok  1 internal  2 usage  3 node unreachable  4 insufficient balance  5 fee too low
      6 rejected by node  7 not found  8 timeout  9 node busy (5xx)  10 signature invalid
      JSON errors carry the same code as "exit_code" and its name as "error_class".

    """

    static func printUsage(_ cmd: String, _ params: [ParamDef], _ io: Io) {
        let args = params.map { $0.required ? " <\($0.name)>" : " [\($0.name)]" }.joined()
        let list = params.map { "  " + pad($0.name, 22) + $0.help }.joined(separator: "\n")
        io.stdout("zbc-cli \(cmd)\n\nUsage:\n  zbc-cli \(cmd) [options]\(args) [fee] [api_url]\n\n\(usageText)\nParameters:\n\(list)\n")
    }

    static func messageBytes(_ text: String, _ hex: Bool) throws -> [UInt8] {
        if !hex { return Array(text.utf8) }
        guard Enc.isHex(text), let b = Enc.unhex(text) else { throw ToolError.usage("--hex message is not valid hex") }
        return b
    }

    static func client(_ o: Options) -> Client { Client(api: o.api, timeoutSeconds: Double(o.timeout)) }

    static func runSignMessage(_ v: [String: String], _ o: Options, _ io: Io) throws -> Int {
        guard Enc.isHex(v["sender_privkey"] ?? "", 64), let kp = try? KeyPair(hex: v["sender_privkey"]!) else { throw ToolError.usage("Private key must be 64 hex characters (32 bytes)") }
        let msg = try messageBytes(v["message"]!, o.hex)
        // ZBC-MSG-v2 binds the signature to one chain: the genesis comes from --genesis or the node, as for transactions.
        let ctx = try signingContext(o, client(o), io)
        guard ctx.genesisHash.count == 32 else { throw ToolError.usage("ZBC-MSG-v2 binds the signature to one chain: it needs the chain's genesis (a node, or --genesis <hex>)") }
        let s = Message.sign(kp, msg, genesisHash: ctx.genesisHash)
        if o.verbose { io.stdout("Address:   \(s.address)\nDigest:    \(s.digest)\nSignature: \(s.signature)\n"); return 0 }
        var m: [(String, Any)] = [("success", true), ("scheme", s.scheme), ("genesis_hash", s.genesisHash), ("address", s.address), ("public_key", s.publicKey), ("message_hex", s.messageHex), ("digest", s.digest), ("signature", s.signature)]
        if !o.hex { m.append(("message", v["message"]!)) }
        out(io, m); return 0
    }

    static func runVerifyMessage(_ v: [String: String], _ o: Options, _ io: Io) throws -> Int {
        guard let pub = Message.publicKey(of: v["address"]!) else { throw ToolError.usage("address must be a ZBC_ account (Ed25519) address") }
        let msg = try messageBytes(v["message"]!, o.hex)
        guard Enc.isHex(v["signature"]!) else { throw ToolError.usage("signature must be hex") }
        guard v["signature"]!.utf8.count == 128 else { throw ToolError.usage("signature must be 64 bytes (128 hex characters)") }
        // v2 first (needs the chain genesis: --genesis <hex> or a node; unknown = skipped), then v1 until its sunset.
        var genesis: [UInt8]? = nil
        do { let g = try signingContext(o, client(o), io).genesisHash; if g.count == 32 { genesis = g } } catch is ToolError {}
        let r = Message.check(v["address"]!, msg, Enc.unhex(v["signature"]!)!, genesisHash: genesis)
        let valid = r.valid
        let address = Address.encode(pub, prefix: "ZBC")!
        let code = valid ? ExitCode.ok : ExitCode.verifyFailed
        if o.verbose { io.stdout("\(valid ? "VALID" : "INVALID") signature for \(address)\n"); return code }
        out(io, [("success", true), ("valid", valid), ("scheme", r.scheme), ("address", address), ("digest", Enc.hex(r.digest)), ("exit_code", code), ("error_class", ExitCode.errorClass(code))])
        return code
    }

    static func runDecryptMessage(_ v: [String: String], _ o: Options, _ io: Io) throws -> Int {
        guard Enc.isHex(v["sender_privkey"] ?? "", 64), let kp = try? KeyPair(hex: v["sender_privkey"]!) else { throw ToolError.usage("Private key must be 64 hex characters (32 bytes)") }
        guard Enc.isHex(v["message_hex"]!), let field = Enc.unhex(v["message_hex"]!) else { throw ToolError.usage("message_hex must be hex") }
        guard Encryption.isSealed(field) else { throw ToolError.usage("message is not encrypted (no ZBE1 prefix)") }
        guard let plaintext = Encryption.openSealed(field, recipientSeed: kp.seed) else {
            throw ToolError(ExitCode.verifyFailed, "decryption failed: the key does not open this message, or it is corrupted")
        }
        let text = String(decoding: plaintext, as: UTF8.self)
        if o.verbose { io.stdout(text + "\n"); return 0 }
        out(io, [("success", true), ("recipient", kp.address), ("message", text), ("message_hex", Enc.hex(plaintext))])
        return 0
    }

    static func signingContext(_ o: Options, _ client: Client, _ io: Io) throws -> SigningContext {
        let g = o.genesis.isEmpty ? (io.env("ZOOBC_GENESIS_HASH") ?? "") : o.genesis
        if !g.isEmpty { do { return try SigningContext.of(g) } catch let e as Address.Invalid { throw ToolError.usage(e.message) } }
        do { return try client.signingRule() } catch let e as ToolError {
            if e.kind != .plain { throw e }   // it answered, and is no node of a chain: the words are its own
            if (e.code == ExitCode.nodeUnreachable || e.code == ExitCode.timeout) && e.field("http_code") == nil {   // no answer; an answer's status is named in its own words
                throw ToolError(e.code, "\(e.code == ExitCode.timeout ? "timed out reading" : "cannot read") /api/v1/node/info from \(o.api) to learn which chain to sign for; pass --genesis <hex> to sign for a known chain")
            }
            throw e
        }
    }

    /// Refuse what is wrong for the kind of node keys the chain has; a command that signs for a node asks, unless --genesis or
    /// --offline says not to. ZOOBC_GENESIS_HASH alone names the chain to sign for and does not stop the question (node-keys.md 7).
    static func checkChain(_ def: TxDef, _ v: [String: String], _ o: Options, _ client: Client, _ ctx: SigningContext, _ io: Io) throws {
        guard o.genesis.isEmpty, !o.offline, NodeKeys.isNodeCommand(def.command) else { return }
        var known = ctx.typedNodeKeys
        if !(io.env("ZOOBC_GENESIS_HASH") ?? "").isEmpty {   // the chain to sign for came from the environment: node/info was not read yet
            let info = try client.nodeInfo()
            known = NodeKeys.typedNodeKeys(info?.isObject == true ? info : nil)
        }
        let typed = known ?? NodeKeys.typedNodeKeys(nil, feeParams: client.feeParams())
        if typed == nil {
            throw ToolError(ExitCode.nodeUnreachable, "cannot read /api/v1/blockchain/fee-params from \(o.api) to learn how this chain names a node's key; pass --genesis <hex> to sign for a known chain")
        }
        try NodeKeys.checkLayout(def, v, typed: typed)
    }

    /// The signing key pair; a typed node key makes it the node's own account, which pays no fee and takes no escrow.
    static func sender(_ def: TxDef, _ v: [String: String], _ o: inout Options) throws -> KeyPair {
        let text = v[def.sender_key] ?? ""
        o.feeGiven = o.fee != nil
        guard NodeKeys.dutyCommands.contains(def.command), NodeKeys.isKeyText(text) else {
            o.fee = o.fee ?? defaultFee
            do { return try KeyPair(hex: text) } catch let e as Address.Invalid { throw ToolError.usage(e.message) }
        }
        let pair: KeyPair
        do { pair = try NodeKeys.keyPair(text) } catch let e as Address.Invalid { throw ToolError.usage("\(def.sender_key): \(e.message)") }
        if o.escrow != nil { throw ToolError.usage("a node's own account cannot send an escrow") }
        if NodeKeys.paidByTheNode.contains(def.command) { o.fee = o.fee ?? defaultFee; return pair }
        if (o.fee ?? 0) != 0 { throw ToolError.usage("a node's own account pays nothing: leave the fee out (0)") }
        o.fee = 0
        return pair
    }

    // The question what a transaction costs (api.md 3c).
    static let feeDoubtBytes = 256               // body, message and escrow part above this may well cost more than the default fee
    static let feeCeiling: UInt64 = 500000000    // 5 ZBC: the most that is paid because a node says so
    static let attestEvent: UInt32 = 17, scheduledTransfer: UInt32 = 29
    static let transactionExpirationSeconds: Int64 = 3600   // a block can carry a transaction for an hour after its timestamp

    /// The default fee, raised to what the node says the transaction costs at least (api.md 3c). A fee the caller gave, and a
    /// duty's 0, are never changed. Without an answer the default stays, and standard error says so where it may well be too
    /// little: a long transaction, a schedule of several fires, a node's own that pays. Throws above the ceiling, before anything
    /// is signed.
    static func feeOfSize(_ type: UInt32, _ o: Options, _ client: Client, _ sender: KeyPair, _ body: [UInt8], _ message: [UInt8], _ timestamp: Int64, _ escrow: Escrow?,
                          _ fee: Int64, _ actions: Int, _ io: Io) throws -> Int64 {
        if o.feeGiven || fee <= 0 { return fee }
        let ofNode = sender.typedNode
        var fires: UInt32 = 0
        if type == scheduledTransfer && body.count >= 28 { for i in (24..<28).reversed() { fires = (fires << 8) | UInt32(body[i]) } }   // after three 8-byte fields
        let size = body.count + message.count + (try escrow.map { try $0.bytes().count } ?? 0)
        let doubtful = size > feeDoubtBytes || fires > 1 || ofNode
        var query: [(String, String)] = [("type", "\(type)"), ("body_length", "\(body.count)"), ("message_length", "\(message.count)")]
        if type == attestEvent || ofNode { query.append(("sender", Enc.hex(sender.accountBytes))) }   // who sends decides whether it pays
        if fires != 0 { query.append(("fires", "\(fires)")) }   // the node prices a schedule once per fire
        if type == Commands.setBlockLines { query.append(("body", Enc.hex(body))) }   // its price is that of its lines
        if actions != 0 { query.append(("actions", "\(actions)")) }
        if let e = escrow {
            let (lock, over) = e.timeout.subtractingReportingOverflow(timestamp)
            if over { throw ToolError.usage("the escrow's timeout \(e.timeout) and the transaction's time \(timestamp) are no times an escrow can be held between; nothing was signed") }
            query += [("escrow", "1"), ("escrow_instruction_length", "\(e.instruction.utf8.count)"), ("escrow_lock_seconds", "\(max(0, lock))"),
                      ("escrow_approver_length", "\(try e.approverAccount().count)"), ("escrow_kind", e.escrowRequestId != 0 ? "request" : "single")]
        }
        guard let asked = o.offline ? nil : client.estimateFee(query) else {
            if doubtful {
                io.stderr("fee: \(o.offline ? "no node is asked (--offline)" : "the node did not name one"), so the default of \(fee) atomic units is assumed; this transaction can cost more: give --fee <n>\n")
            }
            return fee
        }
        if asked <= UInt64(fee) { return fee }
        if asked > feeCeiling {
            throw ToolError.usage("the node at \(o.api) names a fee of \(asked) atomic units for this transaction of \(size) bytes, above the 5 ZBC this tool pays without being told: "
                                  + "ask another node, or give --fee if it is meant; nothing was signed")
        }
        io.stderr("fee: \(asked) atomic units, the minimum the node names for this transaction (the default, \(fee), is below it)\n")
        return Int64(asked)
    }

    static let innerFeeLeast: Int64 = 10000000   // 0.1 ZBC: the least a multisig's inner payment is signed with when its fee is left empty

    /// The fee of the SendZBC inside a multisig when none was typed (api.md 3c): the node's price for it, at least 0.1 ZBC.
    /// Every participant signs it, so nobody can raise it afterwards: too little where the voted fee scale is high, and the inner
    /// payment stays pending for ever. --offline, or no answer: 0.1 ZBC, and standard error says that it is assumed. Throws above
    /// the ceiling, before anything is signed.
    static func innerFee(_ o: Options, _ client: Client, _ io: Io) throws -> Int64 {
        let query: [(String, String)] = [("type", "\(Transaction.sendZBC)"), ("body_length", "8"), ("message_length", "0")]   // the outer escrow is not its
        guard let asked = o.offline ? nil : client.estimateFee(query) else {
            io.stderr("inner fee: none was given and \(o.offline ? "no node is asked (--offline)" : "the node at \(Typed.withoutKeys(o.api)) did not name one"), so \(innerFeeLeast) atomic units (0.1 ZBC) is assumed. "
                      + "This inner transaction can cost more: ask a node GET /api/v1/blockchain/estimate-fee?type=\(Transaction.sendZBC)&body_length=8&message_length=0 and give it as inner_fee.\n")
            return innerFeeLeast
        }
        if asked <= UInt64(innerFeeLeast) { return innerFeeLeast }
        if asked > feeCeiling {
            throw ToolError.usage("the node at \(o.api) names a fee of \(asked) atomic units for this transaction of 8 bytes, above the 5 ZBC this tool pays without being told: "
                                  + "ask another node, or give the inner fee if it is meant; nothing was signed")
        }
        io.stderr("the inner fee: \(asked) atomic units, the minimum the node names for this transaction (the default, \(innerFeeLeast), is below it)\n")
        return Int64(asked)
    }

    /// The bytes of --message; with --encrypt sealed to the recipient's key (signing.md 8).
    static func message(_ o: Options, _ recipient: [UInt8]) throws -> [UInt8] {
        let message = Array((o.message ?? "").utf8)
        guard o.encrypt && !message.isEmpty else { return message }
        guard recipient.count == 36, !recipient[0..<4].contains(where: { $0 != 0 }) else { throw ToolError.usage("--encrypt is only supported for ZBC recipients") }
        guard let sealed = Encryption.seal(message, recipientPublicKey: Array(recipient[4..<36])) else { throw ToolError.internalError("sealing failed") }
        return sealed
    }

    /// Sign one transaction and, unless --offline, send it: (exit code, the answer). `held` is told the outcome first (offline,
    /// accepted, refused, not_sent, unknown) and may add fields to the answer. `ownFee`: the fee is the chain's own figure for
    /// this command (a voucher's, an allowance's) and no price by size replaces it.
    static func send(_ command: String, _ o: Options, _ client: Client, _ ctx: SigningContext, _ sender: KeyPair, _ built: Commands.Built, _ timestamp: Int64,
                     _ common: [(String, Any)], _ feeIn: Int64, _ io: Io, actions: Int = 0, held: ((String) -> [(String, Any)])? = nil, ownFee: Bool = false) throws -> (Int, [(String, Any)]) {
        let message = try self.message(o, built.recipient)
        var fee = feeIn
        let signed: SignedTransaction
        do {
            if !ownFee { fee = try feeOfSize(built.type, o, client, sender, built.body, message, timestamp, built.escrow, fee, actions, io) }
            signed = try Transaction.sign(type: built.type, timestamp: timestamp, sender: sender, recipient: built.recipient, fee: fee, body: built.body, ctx: ctx, escrow: built.escrow, message: message)
        } catch let e as Address.Invalid {   // a node's account that came from a node's answer or a file
            throw ToolError.usage(e.node ? e.message : "Invalid escrow approver: \(e.message)")
        }
        let hash = Enc.hex(signed.hash), bytes = Enc.hex(signed.bytes)
        let fields: [(String, Any)] = [("transaction_hash", hash), ("transaction_type", Int(built.type)), ("sender_account_address", signed.payloadField("sender_account_address") ?? ""),
                                       ("recipient_account_address", signed.payloadField("recipient_account_address") ?? ""), ("fee", fee), ("timestamp", timestamp)]
        var more: [(String, Any)] = []
        if let m = o.message, !m.isEmpty { more.append(("message", m)) }
        if let e = signed.payloadField("escrow") { more.append(("escrow", e)) }
        Fields.merge(&more, common)
        let tell: (String) -> [(String, Any)] = { held?($0) ?? [] }
        if o.offline {
            var m: [(String, Any)] = [("success", true), ("offline", true)] + fields + [("signing_version", signed.signingVersion)]
            if !signed.genesisHash.isEmpty { m.append(("genesis_hash", Enc.hex(signed.genesisHash))) }
            m += [("unsigned_bytes", Enc.hex(signed.unsigned)), ("digest", Enc.hex(signed.digest)), ("signature", Enc.hex(signed.signature)), ("transaction_bytes", bytes), ("payload", signed.payload)]
            Fields.merge(&m, more); Fields.merge(&m, tell("offline"))
            return (ExitCode.ok, m)
        }
        let reply: Client.Reply
        do { reply = try client.submit(signed.payload) } catch var e as ToolError {
            let outcome = e.field("outcome") as? String ?? "unknown"
            e.message = Typed.withoutKeys(e.message)   // this error leaves in the answer, not through emitError: it names --api, which was typed
            var m = e.json
            Fields.merge(&m, [("outcome", outcome), ("transaction_hash", hash), ("transaction_bytes", bytes)]); Fields.merge(&m, common); Fields.merge(&m, tell(outcome))
            return (e.code, m)
        }
        let j = Client.judgePost(reply.status, reply, txHash: hash, api: o.api, location: client.location)
        if j.outcome != "accepted" {
            var m = ToolError(j.code, Typed.withoutKeys(j.words), extra: [("http_code", reply.status), ("api_response", reply.body), ("outcome", j.outcome),
                                                                         ("transaction_hash", hash), ("transaction_bytes", bytes)]).json
            Fields.merge(&m, common); Fields.merge(&m, tell(j.outcome))
            return (j.code, m)
        }
        var m: [(String, Any)] = [("success", true)] + fields + [("api_response", reply.body)]
        Fields.merge(&m, more); Fields.merge(&m, tell("accepted"))
        return (ExitCode.ok, m)
    }

    private static func show(_ out: [(String, Any)], _ name: String) -> String { Fields.get(out, name).map { "\($0)" } ?? "" }

    static func printAnswer(_ command: String, _ o: Options, _ code: Int, _ answer: [(String, Any)], _ io: Io) -> Int {
        if !o.verbose { out(io, answer) }
        else if code != ExitCode.ok {
            let http = (Fields.get(answer, "http_code") as? Int).flatMap { $0 != 0 ? "HTTP \($0)\n" : nil } ?? ""
            io.stderr("FAILED: \(show(answer, "error")) (\(ExitCode.errorClass(code)))\n\(http)Transaction hash:  \(show(answer, "transaction_hash"))\nTransaction bytes: \(show(answer, "transaction_bytes"))\n")
        } else if Fields.get(answer, "offline") as? Bool == true {
            let g = show(answer, "genesis_hash")
            io.stdout("OFFLINE: transaction built and signed, not submitted\n\nTransaction hash:  \(show(answer, "transaction_hash"))\nSigning version:   \(show(answer, "signing_version"))\(g.isEmpty ? "" : " (genesis \(g))")\n"
                      + "Timestamp:         \(show(answer, "timestamp"))\nUnsigned bytes:    \(show(answer, "unsigned_bytes"))\nDigest:            \(show(answer, "digest"))\nSignature:         \(show(answer, "signature"))\n"
                      + "Transaction bytes: \(show(answer, "transaction_bytes"))\nPayload:           \(JSONText.dumps(Fields.get(answer, "payload") ?? [] as [(String, Any)]))\n")
        } else { io.stdout("SUCCESS: \(command) submitted!\n\nTransaction Hash: \(show(answer, "transaction_hash"))\n") }
        return code
    }

    static func runTransaction(_ def: TxDef, _ vIn: [String: String], _ oIn: Options, _ io: Io) throws -> Int {
        var v = vIn, o = oIn
        var typedKeys: [String] = []
        if NodeKeys.dutyCommands.contains(def.command) && NodeKeys.isKeyText(v[def.sender_key] ?? "") { typedKeys.append(def.sender_key) }
        if NodeKeys.typedLayout(def.command, v) { typedKeys += ["node_privkey", "new_node_privkey"] }   // read as a node's key, proof line or name below
        if def.command == "queue-attendance" && typedKeys.isEmpty {
            throw ToolError.usage("node_privkey: a queue attendance is signed by the node's typed key: ed25519:<64 hex characters>")
        }
        for p in def.params {
            if (p.name == "recipient" && def.recipient == "required") || p.name == "receiver" { continue }   // the envelope's recipient is read below, with --chain
            if typedKeys.contains(p.name) { continue }   // read as a node's typed key below
            let cur = v[p.name] ?? ""
            if !cur.isEmpty || p.required || p.min_bytes != nil { v[p.name] = try Body.validateParam(p, cur) }
        }
        try checkCommandOptions(def, o)
        for (k, x) in o.opts { v[k] = x }   // a command's own options, under their names with the two dashes
        let timestamp = o.timestamp ?? Int64(Date().timeIntervalSince1970)
        try Commands.checkValues(def.command, v, timestamp: timestamp)
        if def.custom == "voucher_claim" { return try runVoucherClaim(def, v, o, timestamp, io) }
        let sender = try self.sender(def, v, &o)
        do { try NodeKeys.checkNodeArgs(def, v, sender: sender) } catch let e as Address.Invalid { throw ToolError.usage(e.message) }
        var recipient: [UInt8] = []
        var extra: [(String, Any)] = []
        if def.recipient == "required" || def.recipient.hasPrefix("from:") {   // before anything is asked of the node
            // the envelope's recipient: the parameter `recipient`, read with --chain; or another parameter, read without it
            let named = def.recipient.hasPrefix("from:") ? String(def.recipient.dropFirst(5)) : "recipient"
            let r: ParsedAddress
            do { r = try Address.parseAccount(v[named] ?? "", chain: named == "recipient" ? o.chain : "", role: named) }
            catch let e as Address.Invalid { throw ToolError.usage(e.node ? e.message : "invalid \(named) address: \(e.message)") }
            recipient = r.bytes
            if named == "recipient" { extra.append(("recipient", r.display)); extra.append(("recipient_type", r.typeName)) }
        }
        var files: [String: [UInt8]] = [:]
        for p in def.params where p.kind == "file" {
            guard let d = Files.read(v[p.name] ?? "") else { throw ToolError.usage("cannot read the file " + (v[p.name] ?? "")) }
            files[p.name] = d
        }
        let actions = def.custom == "batch" ? try Commands.readBatch(def.command, name: v["file"] ?? "", content: files["file"] ?? [], chain: o.chain) : []
        let most = min(actions.count, Commands.batchMax[def.command] ?? 0)   // the fee is paid per line, and what is signed is their sum
        if o.fee!.multipliedReportingOverflow(by: Int64(most)).overflow {
            throw ToolError.usage("--fee \(o.fee!) for each of the \(most) lines of a transaction is more than \(Int64.max), the most a fee can be: nothing was signed")
        }
        if let t = o.token {
            guard def.command == "liquid-payment" else { throw ToolError.usage("--token applies to liquid-payment only") }
            // read as the parameter token_id is, and compared with it as a number: one token, named twice, is one token
            let token = try Body.parseInteger(t, kind: "int64", name: "--token")
            if o.tokenNamed, try Body.parseInteger(v["token_id"] ?? "", kind: "int64", name: "token_id") != token { throw ToolError.usage("token_id and --token disagree; give it once") }
            v["token_id"] = String(token)
        }
        let client = self.client(o)
        if def.custom == "allowance_reply" && o.offline { throw ToolError.usage("allowance-reply asks the node for the allowance; it does not run --offline") }
        let ctx = try signingContext(o, client, io)
        do { try checkChain(def, v, o, client, ctx, io) } catch let e as Address.Invalid { throw ToolError.usage(e.message) }
        if def.custom == "batch" { return try runBatch(def, actions, o, client, ctx, sender, timestamp, io) }
        if def.custom == "voucher_create" { return try runVoucherCreate(def, v, o, client, ctx, sender, timestamp, io) }
        var built = Commands.Built(def.type, recipient, [], escrow: o.escrow)
        if let label = def.custom, Commands.custom.contains(label) {
            let size = (o.message ?? "").utf8.count
            built = try Commands.build(def, v, sender: sender, ctx: ctx, chain: o.chain, client: o.offline ? nil : client,
                                       messageBytes: size + (o.encrypt && size != 0 ? Encryption.sealedOverhead : 0), escrowGiven: o.escrow != nil, feeGiven: o.feeGiven)
            built.escrow = built.escrow ?? o.escrow
            Fields.merge(&extra, built.extra)
        } else if def.custom == "multisig" || def.custom == "settle" {
            if def.custom == "multisig" && (v["inner_fee"] ?? "").isEmpty {
                v["inner_fee"] = String(try innerFee(o, client, io))   // after the chain is known: nothing is asked for a chain that is not signed for
            }
            let (b, more) = try Custom.body(Custom.Input(def: def, params: v, sender: sender, ctx: ctx, timestamp: timestamp, block: nil))
            built.body = b
            Fields.merge(&extra, more)
        } else {
            // a proof line names its own block: offline nothing is asked then; online the latest block says whether the line is too old
            let block = NodeKeys.needsReferenceBlock(def, v) || (def.needs_node && !o.offline) ? try client.latestBlock() : nil
            let bc = Body.Context(sender: sender, files: files)
            do {
                Fields.merge(&extra, try Custom.computeFields(Custom.Input(def: def, params: v, sender: sender, ctx: ctx, timestamp: timestamp, block: block), bc))
                built.body = try Body.build(def, v, bc)
            } catch let e as Address.Invalid { throw ToolError.usage(e.message) }
        }
        if def.command == "claim-node" {
            // the node's owner is the recipient; another claimer's claim carries the notice as its message (it replaces --message)
            let nodeName: [UInt8]
            if typedKeys.contains("node_privkey") {
                do { nodeName = try NodeKeys.nodeArg(v["node_privkey"] ?? "").hash } catch let e as Address.Invalid { throw ToolError.usage("node_privkey: \(e.message)") }
            } else { nodeName = try KeyPair(hex: v["node_privkey"] ?? "").publicKey }
            let registry = try client.nodes()
            var notice = try Custom.claimNotice(registry, nodePublicKey: nodeName, claimer: sender.accountBytes)
            if !notice.message.isEmpty {   // someone else's claim: the notice states the chain's own wait, asked of the node only now
                if let delay = client.feeParams()?["node_claim_delay_blocks"]?.int64, delay > 0 {
                    notice = try Custom.claimNotice(registry, nodePublicKey: nodeName, claimer: sender.accountBytes, delayBlocks: delay)
                }
            }
            built.recipient = notice.recipient; o.message = notice.message
        }
        // never a private key: kind privkey, and by name too, should a description ever mis-declare one. What a fact is made of is in
        // body_hex (commands.md 7).
        for p in def.params where !(def.custom == "escrow_fact" && ["a", "b", "c", "d"].contains(p.name)) && !["privkey", "voucher", "file"].contains(p.kind) && !p.name.hasSuffix("privkey") && !p.name.hasSuffix("privkeys") && p.name != "recipient" && !Fields.has(extra, p.name) {
            let val = v[p.name] ?? ""
            if ["int64", "uint64", "uint32", "uint8"].contains(p.kind), Body.digitsOnly(val, minus: true) {
                if let n = Int64(val) { extra.append((p.name, n)) } else if let n = UInt64(val) { extra.append((p.name, n)) } else { extra.append((p.name, val)) }
            } else { extra.append((p.name, val)) }
        }
        if def.command == "block-set" || def.command == "block-remove" { Fields.put(&extra, "lines", Fields.get(built.extra, "lines") ?? [] as [Any]) }
        if def.command == "approve-escrow" {
            Fields.put(&extra, "escrowed_transaction_hash", v["transaction_hash"] ?? "")
            Fields.put(&extra, "transaction_id", Transaction.id(Enc.unhex(v["transaction_hash"] ?? "") ?? [UInt8](repeating: 0, count: 8)))
            Fields.drop(&extra, "transaction_hash")
        }
        Fields.put(&extra, "sender", def.custom != "sender_list" ? sender.address : (v["sender"] ?? ""))
        if Fields.get(extra, "proof_verified") as? Bool == false { io.stderr(proofNotChecked + "\n") }
        var fee = o.feeGiven || built.fee == nil ? o.fee! : built.fee!
        if !o.feeGiven {
            let (times, over) = fee.multipliedReportingOverflow(by: built.feeTimes)
            if over { throw ToolError.usage("the fee of \(built.feeTimes) times \(fee) atomic units is more than a transaction's fee can be; nothing was signed") }
            fee = times
        }
        let (code, answer) = try send(def.command, o, client, ctx, sender, built, timestamp, extra, fee, io, ownFee: built.fee != nil)
        return printAnswer(def.command, o, code, answer, io)
    }

    /// commands.md 3: one transaction after the other; the first that is not taken stops the run. One answer for all of them.
    static func runBatch(_ def: TxDef, _ actions: [Commands.BatchAction], _ o: Options, _ client: Client, _ ctx: SigningContext, _ sender: KeyPair, _ timestamp: Int64, _ io: Io) throws -> Int {
        let command = def.command, per = Commands.batchMax[command]!
        var rows: [[(String, Any)]] = []
        var code = ExitCode.ok, sent = 0
        for start in stride(from: 0, to: actions.count, by: per) {
            let part = Array(actions[start..<min(start + per, actions.count)]), partFee = o.fee! * Int64(part.count)   // it fits: runTransaction looked
            var row: [(String, Any)] = [("index", rows.count + 1), ("first_line", part[0].line), ("last_line", part[part.count - 1].line), ("actions", part.count)]
            let total = part.reduce(Int64(0) as Int64?) { sum, a in sum.flatMap { let (s, over) = $0.addingReportingOverflow(a.amount); return over ? nil : s } }
            if let t = total { row.append(("total_amount", t)) }   // a greater sum is said by its absence, the same in every tool
            defer { rows.append(row) }
            if code != ExitCode.ok { row.append(("status", "not sent")); continue }
            let built = Commands.Built(def.type, [], Commands.batchBody(command, part), escrow: o.escrow)
            var rc: Int, answer: [(String, Any)]
            do { (rc, answer) = try send(command, o, client, ctx, sender, built, timestamp, [], partFee, io, actions: part.count) }
            catch var e as ToolError {   // stopped before anything was signed: the rows before it stand, so the answer is still the summary
                e.message = Typed.withoutKeys(e.message)   // this error leaves in a row, not through emitError: it names --api, which was typed
                rc = e.code; answer = e.json; Fields.put(&answer, "outcome", "not_sent")
            }
            row.append(("fee", Fields.get(answer, "fee") ?? partFee))
            if let h = Fields.get(answer, "transaction_hash") { row.append(("transaction_hash", h)) }
            if rc == ExitCode.ok {
                row.append(("status", o.offline ? "signed (offline)" : "submitted"))
                sent += part.count
                if o.offline { row.append(("transaction_bytes", Fields.get(answer, "transaction_bytes") ?? "")) }
                continue
            }
            code = rc
            let outcome = Fields.get(answer, "outcome") as? String ?? ""
            row += [("status", outcome == "unknown" ? "unknown (check /status)" : outcome == "refused" ? "refused" : "not sent"), ("exit_code", rc), ("error_class", ExitCode.errorClass(rc)),
                    ("error", Fields.get(answer, "error") ?? "")]
            if outcome == "unknown" { row.append(("transaction_bytes", Fields.get(answer, "transaction_bytes") ?? "")) }
        }
        if !o.verbose {
            var m: [(String, Any)] = [("success", code == ExitCode.ok), ("command", command), ("lines", actions.count), ("lines_sent", sent), ("transactions", rows.map { $0 as Any })]
            if code != ExitCode.ok { m += [("exit_code", code), ("error_class", ExitCode.errorClass(code))] }
            out(io, m)
            return code
        }
        func right(_ s: String, _ n: Int) -> String { String(repeating: " ", count: max(0, n - s.count)) + s }
        var s = "\(command): \(actions.count) lines, \(rows.count) transaction(s)\n\n  #  lines        actions  total amount        fee         status            transaction hash\n"
        for r in rows {
            s += "\(right(show(r, "index"), 3))  \(pad("\(show(r, "first_line"))-\(show(r, "last_line"))", 11))  \(right(show(r, "actions"), 7))  \(right(Fields.has(r, "total_amount") ? show(r, "total_amount") : "-", 18))  "
            s += "\(right(Fields.has(r, "fee") ? show(r, "fee") : "0", 10))  \(pad(show(r, "status"), 16))  \(Fields.has(r, "transaction_hash") ? show(r, "transaction_hash") : "-")\n"
            if Fields.has(r, "error") { s += "     \(show(r, "error"))\n" }
        }
        s += "\n\(sent) of \(actions.count) lines \(o.offline ? "signed" : "submitted")\(code == ExitCode.ok ? "" : "; stopped: " + ExitCode.errorClass(code))\n"
        io.stdout(s)
        return code
    }

    /// commands.md 4.1: the QR texts, written before anything is signed, owner-only, as <path>.unconfirmed; the node's answer names it.
    final class VoucherFile {
        let final: String
        private(set) var path: String

        init(_ path: String, lines: String) throws {
            final = path; self.path = path + ".unconfirmed"
            var st = stat()
            if lstat(path, &st) == 0 {
                throw ToolError.usage("cannot write the vouchers' QR texts: \(path) is there already (never overwritten): nothing was signed; name another place with --qr-file")
            }
            let refusal = ToolError.usage("cannot write the vouchers' QR texts to \(self.path) (a new file, owner-only): nothing was signed; name another place with --qr-file")
            let fd = open(self.path, O_WRONLY | O_CREAT | O_EXCL, 0o600)
            if fd < 0 { throw refusal }
            let bytes = Array(lines.utf8)
            var done = 0, ok = true
            while done < bytes.count && ok {
                let n = bytes[done...].withUnsafeBytes { write(fd, $0.baseAddress, $0.count) }
                if n <= 0 { ok = false } else { done += n }
            }
            if ok && fsync(fd) != 0 { ok = false }
            if close(fd) != 0 { ok = false }
            if ok && !syncFolder() { ok = false }
            if !ok { unlink(self.path); throw refusal }
        }

        private func syncFolder() -> Bool {   // the name too, not only the bytes, has to be on the disk
            let folder = (final as NSString).deletingLastPathComponent
            let fd = open(folder.isEmpty ? "." : folder, O_RDONLY)
            if fd < 0 { return false }
            defer { close(fd) }
            return fsync(fd) == 0
        }

        private func name(_ to: String) -> Bool {   // link and unlink, never rename: a rename would replace a file that is there
            guard link(path, to) == 0, unlink(path) == 0, syncFolder() else { return false }
            path = to
            return true
        }

        func settle(_ outcome: String) -> [(String, Any)] {
            let state: String
            if outcome == "accepted" { state = name(final) ? "accepted" : "accepted, not renamed" }
            else if outcome == "refused" {
                _ = name(final + ".refused")
                state = "refused: not created; the keys of this refused attempt are kept in case the same signed transaction is sent again"
            } else { state = "unconfirmed" }
            return [("qr_file", path), ("qr_file_state", state)]
        }

        func remove() { unlink(path) }
    }

    /// nil when no calendar holds the time.
    static func utc(_ t: Int64, compact: Bool) -> String? {
        var secs = time_t(t), tm = tm()
        guard gmtime_r(&secs, &tm) != nil else { return nil }
        return String(format: compact ? "%04ld%02ld%02ld-%02ld%02ld%02ld" : "%04ld-%02ld-%02ld %02ld:%02ld:%02ld UTC", Int(tm.tm_year) + 1900, Int(tm.tm_mon) + 1, Int(tm.tm_mday), Int(tm.tm_hour), Int(tm.tm_min), Int(tm.tm_sec))
    }

    static func runVoucherCreate(_ def: TxDef, _ v: [String: String], _ o: Options, _ client: Client, _ ctx: SigningContext, _ sender: KeyPair, _ timestamp: Int64, _ io: Io) throws -> Int {
        let count = Int(v["count"] ?? "") ?? 0, amount = Int64(v["amount"] ?? "") ?? 0, life = UInt32(v["lifetime_blocks"] ?? "") ?? 0, tokenId = Int64((v["token_id"] ?? "").isEmpty ? "0" : v["token_id"]!) ?? 0
        try Commands.checkVoucherAmount(amount, tokenId: tokenId)
        guard ctx.version == 2, ctx.genesisHash.count == 32 else { throw ToolError.usage("a voucher's QR text names its chain: it needs the chain's genesis (a node, or --genesis <hex>)") }
        let pairs = (0..<count).map { _ in KeyPair.random() }
        let first = Enc.hex(pairs[0].publicKey)
        let path = (v["--qr-file"] ?? "").isEmpty ? "vouchers-\(utc(Int64(Date().timeIntervalSince1970), compact: true) ?? "")-\(first.prefix(8)).txt" : v["--qr-file"]!
        // Before anything is signed: a creation never reaches a chain under keys nobody holds.
        let kept = try VoucherFile(path, lines: pairs.map { "\(Commands.voucherQr(genesisHash: ctx.genesisHash, seed: $0.seed))\t\(amount)\t\(Enc.hex($0.publicKey))\n" }.joined())
        let held: (String) -> [(String, Any)] = { outcome in
            var fields = kept.settle(outcome)
            let (expires, over) = timestamp.addingReportingOverflow(transactionExpirationSeconds)   // the transaction is sent: nothing may stop its answer here
            if outcome == "refused", !over, let until = utc(expires, compact: false) { fields.append(("qr_file_expires", until)) }
            io.stderr("\(fields[1].1): the QR texts are in \(fields[0].1) (readable by you only). Each is its voucher's money: keep the file secret.\n")
            return fields
        }
        let code: Int, answer: [(String, Any)]
        do {
            let body = Commands.voucherCreateBody(lifetimeBlocks: life, tokenId: tokenId, entries: pairs.map { (key: $0.publicKey, amount: amount) })
            let extra: [(String, Any)] = [("lifetime_blocks", Int64(life)), ("token_id", String(tokenId)),
                                          ("vouchers", pairs.map { [("claim_key", Enc.hex($0.publicKey)), ("amount", amount)] as [(String, Any)] as Any })]
            let built = Commands.Built(def.type, [], body, escrow: o.escrow)
            let (fee, over) = o.feeGiven ? (o.fee!, false) : o.fee!.multipliedReportingOverflow(by: Int64(count))
            if over { throw ToolError.usage("the fee of \(count) vouchers is more than a transaction's fee can be; nothing was signed") }
            (code, answer) = try send(def.command, o, client, ctx, sender, built, timestamp, extra, fee, io, held: held)
        } catch {   // thrown before anything was signed (a failed submission is returned): no creation can use these keys
            kept.remove()
            throw error
        }
        // anything else that ends the run (an interrupt while the node is asked) leaves the file: the creation may be on its way
        return printAnswer(def.command, o, code, answer, io)
    }

    static func runVoucherClaim(_ def: TxDef, _ v: [String: String], _ oIn: Options, _ timestamp: Int64, _ io: Io) throws -> Int {
        var o = oIn
        let (prefix, seed) = try Commands.parseVoucherQr(v["voucher_qr"] ?? "")
        let sender = try KeyPair(seed: seed)
        if o.offline { throw ToolError.usage("voucher-claim asks the node for the voucher; it does not run --offline") }
        let receiver: [UInt8]
        do { receiver = try Address.parseAccount(v["receiver"] ?? "", chain: o.chain, role: "receiver").bytes }
        catch let e as Address.Invalid { throw ToolError.usage(e.node ? e.message : "invalid receiver address: \(e.message)") }
        let client = self.client(o)
        let ctx = try signingContext(o, client, io)
        guard ctx.genesisHash.count == 32, Enc.hex(Array(ctx.genesisHash.prefix(4))) == prefix else {
            throw ToolError.usage("this voucher is for another network (its chain's genesis begins \(prefix))")
        }
        let found = try Commands.openVouchers(client, claimKey: sender.publicKey, createTxId: v["--create-tx-id"] ?? "")
        var tried: [Any] = []
        o.feeGiven = o.fee != nil
        var code = ExitCode.ok, answer: [(String, Any)] = [], at = 0
        for (i, voucher) in found.enumerated() {
            at = i
            let createTxId = try Body.parseInteger(voucher["create_tx_id"]?.string ?? "", kind: "int64", name: "create_tx_id")
            let fee = o.feeGiven ? o.fee! : try Commands.namedFee(voucher, ["claim_declare_fee", "claim_allowance"], about: "voucher")
            let extra: [(String, Any)] = [("claim_key", Enc.hex(sender.publicKey)), ("create_tx_id", String(createTxId)), ("amount", voucher["amount"] ?? JSON.number("0")),
                                          ("yield", voucher["claim_yield"] ?? JSON.number("0")), ("receiver", v["receiver"] ?? ""), ("open_vouchers", found.count), ("tried", tried)]
            let built = Commands.Built(def.type, receiver, LE.i64(createTxId), escrow: o.escrow)
            (code, answer) = try send(def.command, o, client, ctx, sender, built, timestamp, extra, fee, io, ownFee: true)
            if code == ExitCode.ok || Fields.get(answer, "outcome") as? String != "refused" || i + 1 == found.count { break }   // only a refusal moves on to the next open voucher
            tried.append([("create_tx_id", String(createTxId)), ("transaction_hash", Fields.get(answer, "transaction_hash") ?? ""), ("refused", Fields.get(answer, "error") ?? "")] as [(String, Any)])
        }
        if code == ExitCode.ok && at + 1 < found.count {
            io.stderr("\(found.count - at - 1) more open voucher(s) under this key, yours too: run voucher-claim again for the next\n")
        }
        return printAnswer(def.command, o, code, answer, io)
    }

    /// A command of spec/helpers.json: nothing is sent to the chain (cancel-pending asks one node to forget a transaction).
    static func runHelper(_ def: HelperDef, _ vIn: [String: String], _ o: Options, _ io: Io) throws -> Int {
        var v = vIn
        for (name, _) in o.opts where !def.options.contains(String(name.dropFirst(2))) { throw ToolError.usage("\(name) does not apply to \(def.command)") }
        for (k, x) in o.opts { v[k] = x }
        let client = self.client(o)
        let timestamp = o.timestamp ?? Int64(Date().timeIntervalSince1970)
        let r = try Helpers.run(def.command, v, client: client, context: { try signingContext(o, client, io) }, offline: o.offline, chain: o.chain, timestamp: timestamp)
        if o.verbose {
            io.stdout(r.text)
            if let hint = Fields.get(r.out, "hint") as? String { io.stderr("Hint: \(hint)\n") }
        } else { out(io, r.out) }
        return r.code
    }

    /// The combined command with its arguments as the system gave them. One that is no UTF-8 is a usage error: it is never read, signed
    /// or repeated with other characters in it (cli-contract.md 1).
    public static func run(bytes: [[UInt8]], _ io: Io) -> Int {
        let args = bytes.map(Enc.text)
        guard let bad = args.firstIndex(where: { $0 == nil }) else { return run(args.compactMap { $0 }, io) }
        Typed.forget()
        return emitError(io, ToolError.usage("argument \(bad + 1) is no UTF-8: nothing was signed"), verbose: args.contains("--verbose") || args.contains("-v"))
    }

    /// The combined command; returns the exit code.
    public static func run(_ args: [String], _ io: Io) -> Int {
        // What was typed is collected first thing, before the command is even looked up: no line of this run repeats what may be a key.
        Typed.forget()
        Typed.note(args)
        Typed.note(typedVariables.map { io.env($0) ?? "" })
        if args.isEmpty {
            io.stdout("ZooBC unified transaction CLI\nUsage: zbc-cli <command> <params...> [--api URL] [--fee N] [--timeout S] [--verbose] [--json-input]\n       zbc-cli list   (show all commands)      zbc-cli <command> --help  (options, env vars, exit codes)\n")
            return ExitCode.usage
        }
        let cmd = args[0]
        if cmd == "help" && args.count >= 2 { return printHelp(args[1], io) }
        if ["list", "--help", "-h", "help"].contains(cmd) { printList(io); return 0 }
        guard commandOf(cmd) != nil else { io.stderr("Unknown command: \(Typed.withoutKeys(cmd)) (try `zbc-cli list`)\n"); return ExitCode.usage }
        return runTool(cmd, Array(args.dropFirst()), io)
    }

    /// One command with its own arguments.
    public static func runTool(_ cmd: String, _ args: [String], _ io: Io) -> Int {
        guard let found = commandOf(cmd) else { io.stderr("Unknown command: \(Typed.withoutKeys(cmd)) (try `zbc-cli list`)\n"); return ExitCode.usage }
        let params = found.1
        var verbose = false
        do {
            let (positional, parsed) = try parseArgs(args, io)
            var o = parsed
            verbose = o.verbose
            if o.help { printUsage(cmd, params, io); return 0 }
            let values = try resolveParams(params, positional, &o, io, Input(io.stdin))
            verbose = o.verbose
            // The node's URL is read once, before anything is asked (cli-contract.md 2). With --offline it is not looked at, but for
            // the refusals that hold there too: a URL that is nothing but hex characters is a key in the wrong place, and one that is
            // no UTF-8 (of ZBC_API) is not what anybody wrote.
            let refused = NodeURL.read(o.api).refused
            if !refused.isEmpty && (!o.offline || NodeURL.mayBeAKey(o.api) || NodeURL.isNoText(o.api)) { throw ToolError.usage("--api: " + refused) }
            switch cmd {
            case "sign-message": return try runSignMessage(values, o, io)
            case "verify-message": return try runVerifyMessage(values, o, io)
            case "decrypt-message": return try runDecryptMessage(values, o, io)
            default:
                if let h = Spec.helper(cmd) { return try runHelper(h, values, o, io) }
                return try runTransaction(Spec.command(cmd)!, values, o, io)
            }
        } catch let e as ToolError { return emitError(io, e, verbose: verbose) }
        catch let e as Address.Invalid { return emitError(io, ToolError.internalError(e.message), verbose: verbose) }
        catch { return emitError(io, ToolError.internalError("\(error)"), verbose: verbose) }
    }
}
