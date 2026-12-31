// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation
import XCTest
@testable import ZBC

/// What the vectors and the two checks of scripts/ cannot see: the library's own refusals, a node that answers badly, a key in
/// every wrong place.
final class ContractTests: XCTestCase {
    let seed = T.rep("11", 32), genesis = T.rep("ab", 32), key = T.rep("3a7c", 16)
    var to: String { try! KeyPair(hex: T.rep("22", 32)).address }
    /// A key with 'O' for a digit in its middle: no 48 hex characters in a row.
    var slip: String { T.rep("11", 15) + "1O" + T.rep("11", 16) }

    func code(_ block: () throws -> Void) -> Int {
        do { try block() } catch let e as ToolError { return e.code } catch { return -1 }
        return 0
    }

    /// signing.md 1a: the comparison leaves the top bit of the last byte out, so the list has ten encodings, two of them with
    /// x = 0 and the sign bit set. A forged signature (R of small order, S = 0) under each is refused for two messages.
    func testAPointOfSmallOrderIsRefusedWhateverItsSignBit() throws {
        let listed = (try T.load("node-keys.json")["small_order_points"] as! [String]).map { Enc.unhex($0)! }
        var set = Set<[UInt8]>()
        for p in listed { for bit: UInt8 in [0, 0x80] { set.insert(Array(p[0..<31]) + [p[31] & 0x7f | bit]) } }
        let ten = set.map { Enc.hex($0) }.sorted()
        XCTAssertEqual(ten.count, 10)
        XCTAssertEqual(listed.map { Enc.hex($0) }.sorted(), ten)
        XCTAssertEqual(Ed25519.smallOrder.map { Enc.hex($0) }.sorted(), ten)
        XCTAssertTrue(ten.contains("01" + T.rep("00", 30) + "80"))
        XCTAssertTrue(ten.contains("ec" + T.rep("ff", 31)))
        let zero = [UInt8](repeating: 0, count: 32)
        var forged = 0
        for k in ten { for r in ten { for message in ["pay me everything", "pay me nothing"] {
            forged += 1
            XCTAssertFalse(Ed25519.verify(Array(message.utf8), Enc.unhex(r)! + zero, Enc.unhex(k)!), "\(k) \(r) \(message)")
        } } }
        XCTAssertEqual(forged, 200)
        // a good key: an R of small order under it is refused too, and x = 0 with the sign bit set is no point at all
        let good = try KeyPair(hex: seed).publicKey
        for r in ten { XCTAssertFalse(Ed25519.verify(Array("pay me everything".utf8), Enc.unhex(r)! + zero, good), r) }
        for h in ["01" + T.rep("00", 30) + "80", "ec" + T.rep("ff", 31)] { XCTAssertNil(Ed25519.decode(Enc.unhex(h)!), h) }
        // and a signature that is one still verifies, with every bit of it
        let pair = try KeyPair(hex: seed), message = Array("a message".utf8)
        var signature = pair.sign(message)
        XCTAssertTrue(Ed25519.verify(message, signature, pair.publicKey))
        signature[40] ^= 1
        XCTAssertFalse(Ed25519.verify(message, signature, pair.publicKey))
    }

    /// 25 lines at the ceiling are sent; the 6 lines after them (2 + 6 * 45 bytes) cost more than the ceiling.
    func testAPriceAboveTheCeilingInTheMiddleOfABatch() throws {
        let node = TestNode { r in
            if r.method == "POST" {
                guard let hash = try? T.hashOf(r.json) else { return .init(400, "{\"error\": \"unreadable\"}") }
                return .init(200, "{\"status\": \"staging\", \"transaction_hash\": \"\(hash)\"}")
            }
            let q = r.query
            guard r.route == "/api/v1/blockchain/estimate-fee", q["type"] == "257", q["message_length"] == "0" else { return .init(404, "{\"error\": \"not found\"}") }
            if q["body_length"] == "1127" && q["actions"] == "25" { return .init(200, "{\"minimum_fee\": 500000000}") }
            if q["body_length"] == "272" && q["actions"] == "6" { return .init(200, "{\"minimum_fee\": 500000001}") }
            return .init(404, "{\"error\": \"not found\"}")
        }
        defer { node.stop() }
        let folder = try T.folder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        try T.rep(to + ",1\n", 31).write(toFile: folder + "/p", atomically: true, encoding: .utf8)
        let (rc, out, _) = T.cli(["send-zbc-batch", seed, folder + "/p", "--genesis", genesis, "--api", node.url])
        let j = T.json(out), rows = T.list(j, "transactions")
        XCTAssertEqual(rc, 2, out)
        XCTAssertEqual(T.i64(j["lines_sent"]), 25)
        XCTAssertEqual(rows.map { T.s($0, "status") }, ["submitted", "not sent"])
        XCTAssertEqual(node.posted.map { T.i64($0["fee"]) }, [500000000])
        XCTAssertEqual(T.s(rows[0], "transaction_hash"), try T.hashOf(node.posted[0]))
        XCTAssertTrue(T.s(rows[1], "error").contains("of 272 bytes, above the 5 ZBC"), out)
    }

    func testThePriceBySizeLeavesTheChainsOwnFigures() throws {
        var o = Cli.Options()
        o.offline = true
        var err = ""
        let io = Cli.Io(stdin: { "" }, stdout: { _ in }, stderr: { err += $0 }, env: { _ in nil }, isTty: false)
        let sender = try KeyPair(hex: seed), body = [UInt8](repeating: 120, count: 300)
        func ask(_ fee: Int64) throws -> Int64 { try Cli.feeOfSize(1, o, Client(api: "http://127.0.0.1:9"), sender, body, [], 0, nil, fee, 0, io) }
        XCTAssertEqual(try ask(0), 0)   // a duty's 0 stays
        XCTAssertEqual(try ask(7), 7)   // offline the default stays
        XCTAssertTrue(err.contains("no node is asked (--offline), so the default of 7 atomic units is assumed"), err)
    }

    func testTheNewNodeKeyIsNamed() throws {
        let words = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, or unset the variable to change the stake only"
        let t = try XCTUnwrap(T.list(try T.load("node-keys.json"), "transactions").first { T.s($0, "command") == "update-node" && (T.params($0)["new_node_privkey"] ?? "").hasPrefix("ZBCNODE1:") })
        let p = T.params(t), e = t["expected"] as! [String: Any]
        func args(_ new: [String]) -> [String] {
            ["update-node", T.s(t, "key"), p["node_privkey"]!, p["locked_balance"]!] + new + ["--fee", String(T.i64(t["fee"])), "--timestamp", String(T.i64(t["timestamp"])), "--genesis", T.s(t, "genesis"), "--offline"]
        }
        let env = ["ZBC_NEW_NODE_KEY": p["new_node_privkey"]!]
        for a in [args([]), args([""])] {
            let (rc, out, _) = T.cli(a, env: env)
            XCTAssertEqual(rc, 2, out); XCTAssertEqual(T.s(T.json(out), "error"), words)
        }
        let (rc, out, _) = T.cli(args(["@env"]), env: env)   // named: the key change of the vector
        XCTAssertEqual(rc, 0, out); XCTAssertEqual(T.s(T.json(out), "transaction_hash"), T.s(e, "transaction_hash"))
        // a required key still reads its variable when its place is empty
        let required = [ParamDef(name: "node_privkey", kind: "privkey", required: true, help: "", env: "ZBC_NODE_KEY")]
        var v: [String: String] = [:]
        let nodeKey = "ed25519:" + T.rep("22", 32)
        let io = Cli.Io(stdin: { "" }, stdout: { _ in }, stderr: { _ in }, env: { $0 == "ZBC_NODE_KEY" ? nodeKey : nil }, isTty: false)
        try Cli.readSecrets(required, &v, io, Cli.Input(io.stdin))
        XCTAssertEqual(v["node_privkey"], nodeKey)
        // '-' takes one line of standard input for each key, in the order of the parameters
        let two = [ParamDef(name: "a_privkey", kind: "privkey", required: true, help: ""), ParamDef(name: "b_privkey", kind: "privkey", required: true, help: "")]
        var w = ["a_privkey": "-", "b_privkey": "-"]
        let lines = Cli.Io(stdin: { "first\r\nsecond\n" }, stdout: { _ in }, stderr: { _ in }, env: { _ in nil }, isTty: false)
        try Cli.readSecrets(two, &w, lines, Cli.Input(lines.stdin))
        XCTAssertEqual([w["a_privkey"], w["b_privkey"]], ["first", "second"])
    }

    func testANodeAccountReceivesAndApprovesNothing() throws {
        let sender = try KeyPair(hex: seed), ctx = try SigningContext.of(genesis), other = try KeyPair(hex: T.rep("22", 32)).accountBytes
        let node: [UInt8] = [0x11, 0, 0, 0] + [UInt8](repeating: 1, count: 32)
        XCTAssertThrowsError(try Transaction.sign(type: Transaction.sendZBC, timestamp: 1, sender: sender, recipient: node, fee: 1, body: Transaction.sendZBCBody(1), ctx: ctx)) { e in
            XCTAssertEqual((e as? Address.Invalid)?.message, "a node's own account (type 17) receives nothing: name its owner's account")
            XCTAssertEqual((e as? Address.Invalid)?.node, true)
        }
        let escrow = Escrow(approver: "", timeout: 1, approverBytes: node)
        XCTAssertThrowsError(try Transaction.sign(type: Transaction.sendZBC, timestamp: 1, sender: sender, recipient: other, fee: 1, body: Transaction.sendZBCBody(1), ctx: ctx, escrow: escrow)) { e in
            XCTAssertEqual((e as? Address.Invalid)?.message, "a node's own account (type 17) approves no escrow")
        }
        let name = try NodeKeys.keyPair("ed25519:" + T.rep("22", 32)).address
        XCTAssertThrowsError(try Commands.readBatch("send-zbc-batch", name: "f", content: Array("# x\n\(name),5\n".utf8))) { e in
            XCTAssertTrue(T.message(e).contains("f line 2: a node's own account (type 17) receives nothing"), T.message(e))
        }
    }

    /// cli-contract.md 2: 48 or more hex characters as the host, with or without a scheme, 0x, a port or a path, are a key in the
    /// wrong place. The URL is refused before anything is looked up, also with --offline, and the refusal does not repeat it.
    func testAUrlThatIsNothingButHexNamesNoMachine() throws {
        let k48 = String(key.prefix(48)), k47 = String(key.prefix(47))
        for (url, n) in [(key, 64), ("http://\(key):8080/api", 64), ("HTTPS://0X" + key.uppercased(), 66), (k48, 48), ("http://[\(k48)]:80", 48), ("0x" + k48, 50)] {
            let (asked, why) = NodeURL.read(url)
            XCTAssertEqual(asked, "", url)
            XCTAssertEqual(why, "the node URL is refused: it is nothing but \(n) hex characters, which names no machine. They are not repeated: they may be "
                           + "a key given in the wrong place. Nothing was asked of it", url)
            XCTAssertTrue(NodeURL.mayBeAKey(url), url)
            XCTAssertThrowsError(try Client(api: url).nodeInfo(), url) { e in
                XCTAssertEqual((e as? ToolError)?.code, 2, url)
                XCTAssertFalse(T.message(e).lowercased().contains(key.prefix(40)), url)
            }
        }
        // a host like another, or refused for another reason
        for url in [k47, "0x" + k47, key + ".example.org", "http://node-\(key):8080", "ftp://" + key, key + "g"] { XCTAssertFalse(NodeURL.mayBeAKey(url), url) }
        XCTAssertEqual(NodeURL.read(k47).asked, "http://" + k47)
        let pay = ["send-zbc", seed, to, "1", "--genesis", genesis]
        for args in [["--api", key], ["--api", key, "--offline"], ["1000", key], ["--api", "http://0x\(key):8080/x", "--offline"]] {
            let (rc, out, err) = T.cli(pay + args)
            XCTAssertEqual(rc, 2, "\(args)"); XCTAssertEqual(T.s(T.json(out), "error_class"), "usage", "\(args)"); XCTAssertFalse((out + err).contains(key), "\(args)")
        }
        var (rc, out, err) = T.cli(pay + ["--offline"], env: ["ZBC_API": key])
        XCTAssertEqual(rc, 2); XCTAssertFalse((out + err).contains(key))
        (rc, out, err) = T.cli(["send-zbc", "--json-input", "--genesis", genesis, "--offline"],
                               stdin: T.dumps([("sender_privkey", seed), ("recipient", to), ("amount", "1"), ("api_url", key)]))
        XCTAssertEqual(rc, 2); XCTAssertFalse((out + err).contains(key))
        (rc, out, err) = T.cli(pay + ["--offline", "--api", "ftp://nowhere"])   // --offline: nothing else of the URL is looked at
        XCTAssertEqual(rc, 0, out)
        // the place of the hex test: after the scheme's and the characters', before the port's. A URL the tests before it refuse
        // is refused in their words when a node is asked, and is not looked at with --offline, a key in it or not
        XCTAssertTrue(NodeURL.mayBeAKey(key + ":99999"))
        for (url, words) in [("ftp://" + key, "is neither http:// nor https://"), (key + "/a b", "its path holds"), ("u@" + key, "its host part holds"), ("[" + key, "does not close it")] {
            XCTAssertTrue(NodeURL.read(url).refused.contains(words), url)
            XCTAssertFalse(NodeURL.mayBeAKey(url), url)
            (rc, out, err) = T.cli(pay + ["--api", url])
            XCTAssertEqual(rc, 2, url); XCTAssertTrue(T.s(T.json(out), "error").contains(words), out); XCTAssertFalse((out + err).contains(key), url)
            (rc, out, err) = T.cli(pay + ["--api", url, "--offline"])
            XCTAssertEqual(rc, 0, url); XCTAssertFalse((out + err).contains(key), url)
        }
    }

    /// api.md 3c: with no inner fee given and no price named, 10000000 is signed and standard error says that it is assumed,
    /// offline too. The answer names inner_fee and inner_timestamp; a second signer who gives both again signs the same inner
    /// transaction.
    func testAMultisigNamesWhatTheSecondSignerGives() throws {
        let one = try KeyPair(hex: seed).address, two = to, second = T.rep("22", 32)
        let tail = ["--fee", "7000000", "--timestamp", "1700000123", "--genesis", genesis, "--rule", "multisig_participant_tag=on", "--offline"]
        var (rc, out, err) = T.cli(["multisig", seed, one + "," + two, "2", "0", seed, two, "1000"] + tail)
        let first = T.json(out)
        XCTAssertEqual(rc, 0, out); XCTAssertEqual(T.i64(first["inner_fee"]), 10000000); XCTAssertEqual(T.i64(first["inner_timestamp"]), 1700000123)
        XCTAssertEqual(err, "inner fee: none was given and no node is asked (--offline), so 10000000 atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: "
                       + "ask a node GET /api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0 and give it as inner_fee.\n")
        (rc, out, err) = T.cli(["multisig", second, one + "," + two, "2", "0", second, two, "1000", String(T.i64(first["inner_fee"]))] + tail)
        let again = T.json(out)
        XCTAssertEqual(rc, 0, out); XCTAssertEqual(err, "")
        for k in ["inner_tx_hash", "inner_fee", "inner_timestamp", "participant_digest"] { XCTAssertEqual(T.canonical(again[k] ?? "a"), T.canonical(first[k] ?? "b"), k) }
        XCTAssertFalse(T.s(first, "inner_tx_hash").isEmpty)
        XCTAssertNotEqual(T.s(again, "transaction_hash"), T.s(first, "transaction_hash"))
    }

    /// api.md 1: a whole number of 2 or more that fits 64 bits. A number that is 2 only when cut to 32 bits is no 2, none below 0
    /// is one, and one that fits no 64 bits is no whole number of a node.
    func testTheSigningVersionIsReadAtItsFullWidth() throws {
        func info(_ version: String) -> JSON? { JSON.parse("{\"signing_version\": \(version), \"genesis_hash\": \"\(genesis)\"}") }
        for version in ["2", "3", "4294967297", "4294967298", "9223372036854775808", "18446744073709551615"] {
            XCTAssertNotNil(info(version), version)
            XCTAssertEqual(try Client.signingRule(of: info(version), api: "x").genesisHash, Enc.unhex(genesis)!, version)
        }
        for version in ["-1", "-4294967294", "0", "1", "18446744073709551616", "1180591620717411303424", "2.0", "1e1", "2.5", "\"2\"", "true", "null", "[2]"] {
            XCTAssertNotNil(info(version), version)
            XCTAssertThrowsError(try Client.signingRule(of: info(version), api: "x"), version) { e in
                XCTAssertEqual((e as? ToolError)?.code, 3, version)
                XCTAssertTrue(T.message(e).contains("does not name a chain to sign for"), version)
            }
        }
    }

    /// cli-contract.md 2: ZBC_TIMEOUT is the default of --timeout when it is digits only and from 1 to 86400; anything else is
    /// not used and is no error; what is typed wins, a typed 20 too.
    func testTheTimeOutOfTheEnvironment() throws {
        let cases: [(String, Int64)] = [("1", 1), ("86400", 86400), ("007", 7), ("abc", 20), ("12abc", 20), ("0", 20), ("86401", 20), ("-5", 20), (" 5", 20), ("+5", 20), ("+1", 20), ("5\n", 20),
                                        ("", 20), ("\u{0665}", 20), ("99999999999999999999999999", 20)]
        for (value, want) in cases {
            let io = Cli.Io(stdin: { "" }, stdout: { _ in }, stderr: { _ in }, env: { $0 == "ZBC_TIMEOUT" ? value : nil }, isTty: false)
            XCTAssertEqual(try Cli.parseArgs([], io).1.timeout, want, value.debugDescription)
            XCTAssertEqual(try Cli.parseArgs(["--timeout", "20"], io).1.timeout, 20, value.debugDescription)
            XCTAssertEqual(try Cli.parseArgs(["--timeout-seconds", "3"], io).1.timeout, 3, value.debugDescription)
        }
    }

    /// cli-contract.md 4, the two limits: 48 hex characters in a row, and a whole value of 60 to 130 characters that is hex but
    /// for one or two of them. What the environment gives the tool counts as typed.
    func testWhatMayBeAKey() throws {
        func named(_ n: Int) -> String { "<\(n) hex characters, not repeated: they may be a key>" }
        func whole(_ n: Int) -> String { "<\(n) characters, not repeated: they may be a key>" }
        let run = T.rep("3a7c", 12), short = String(run.prefix(47)).replacingOccurrences(of: "3", with: "5")
        defer { Typed.forget() }
        Typed.forget()
        Typed.note(run, short)
        XCTAssertEqual(Typed.withoutKeys("got: " + run.uppercased()), "got: " + named(48))
        XCTAssertEqual(Typed.withoutKeys("got: " + short), "got: " + short)   // 47: shown
        Typed.forget()
        let wrapped = String(slip.prefix(30)) + "\n" + String(slip.dropFirst(30))
        for (typed, said) in [(slip, slip), ("0x" + slip, "0x" + slip), ("--fee=" + slip, slip), ("{\"amount\": \"\(slip)\"}", slip), (wrapped, wrapped), ("--" + slip, slip),
                              (String(slip.prefix(60)), String(slip.prefix(60))), (slip + T.rep("ab", 33), slip + T.rep("ab", 33))] {
            Typed.note(typed)
            XCTAssertEqual(Typed.withoutKeys("got: \(said.uppercased())."), "got: \(whole(said.unicodeScalars.count)).", typed)
            Typed.forget()
        }
        // no key with a slip: too short, too long, three characters that are no hex, or all of it hex (the run's limit then)
        let ones = T.rep("1", 43)
        for typed in [String(slip.prefix(59)), [ones, ones, ones].joined(separator: "O"), String(slip.prefix(20)) + "xyz" + String(slip.dropFirst(23)), T.rep("11", 23) + "1"] {
            Typed.note(typed)
            XCTAssertEqual(Typed.withoutKeys("got: \(typed)."), "got: \(typed).", typed)
            Typed.forget()
        }
        // a hash nobody typed stays, whatever was typed beside it
        Typed.note(slip)
        XCTAssertEqual(Typed.withoutKeys("hash " + T.rep("cd", 32)), "hash " + T.rep("cd", 32))
        // the environment's values the tool reads: a refusal that quotes one does not repeat it
        for (name, value, args) in [("ZBC_API", "ftp://" + key, ["--genesis", genesis]), ("ZBC_API", "http://\(key).example:99999", ["--genesis", genesis]),
                                    ("ZOOBC_GENESIS_HASH", key + "zz", ["--offline"]), ("ZOOBC_GENESIS_HASH", slip, ["--offline"])] {
            let (rc, out, err) = T.cli(["send-zbc", seed, to, "1", "--fee", "1000"] + args, env: [name: value])
            XCTAssertEqual(rc, 2, "\(name) \(value) \(out)")
            XCTAssertFalse((out + err).contains(key), name)
            XCTAssertFalse((out + err).contains(slip), name)
        }
        // --json-input: the values as they are read count as typed, not only the text. A key with one character written as a
        // JSON escape is no run of hex characters in the raw text, and it is the same key.
        let escaped = String(key.prefix(22)) + "\\u0037" + String(key.dropFirst(23))
        XCTAssertEqual(JSON.parse("\"\(escaped)\"")?.string, key)
        for (command, field, more) in [("sender-list-add", "sender", "\"list\": \"accept\", "), ("set-transact-policy", "categories", "")] {
            let (rc, out, err) = T.cli([command, "--json-input", "--genesis", genesis, "--offline"], stdin: "{\"sender_privkey\": \"\(seed)\", \(more)\"\(field)\": \"\(escaped)\"}")
            XCTAssertEqual(rc, 2, "\(command) \(out)")
            XCTAssertFalse((out + err).contains(key), "\(command): the key is repeated: \(out)\(err)")
        }
    }

    /// commands.md 3: a line of the file counts as typed. A key in any column, whole, cut short or with a wrong character, is
    /// named by its line and its place and not shown: by the command, and by the library's reader on its own.
    func testALineOfABatchFileRepeatsNoKey() throws {
        let good = ["send-zbc-batch": "\(to),1\n", "transfer-token-batch": "42,\(to),1\n"]
        let folder = try T.folder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let path = folder + "/pay.csv"
        var runs = 0
        for bad in [key, String(key.prefix(48)), slip, key.uppercased()] {
            for (command, line) in [("send-zbc-batch", "\(bad),2"), ("send-zbc-batch", "\(to),\(bad)"), ("transfer-token-batch", "42,\(bad),2"),
                                    ("transfer-token-batch", "\(bad),\(to),2"), ("transfer-token-batch", "42,\(to),\(bad)")] {
                let text = good[command]! + line + "\n"
                try text.write(toFile: path, atomically: true, encoding: .utf8)
                let (rc, out, err) = T.cli([command, seed, path, "--genesis", genesis, "--offline"])
                XCTAssertEqual(rc, 2, "\(command) \(out)")
                XCTAssertTrue(out.contains("pay.csv line 2: "), out)
                XCTAssertFalse((out + err).lowercased().contains(bad.lowercased()), "\(command): \(out)")
                Typed.forget()
                XCTAssertThrowsError(try Commands.readBatch(command, name: "pay.csv", content: Array(text.utf8)), command) { e in
                    XCTAssertTrue(e is ToolError)
                    XCTAssertFalse(T.message(e).lowercased().contains(bad.lowercased()), "\(command): \(T.message(e))")
                }
                Typed.forget()
                runs += 1
            }
        }
        XCTAssertEqual(runs, 20)
    }

    /// commands.md 12.6: a 405 is a gateway's answer; the hint is in the JSON, and with --verbose on standard error.
    func testCancelAtAGatewayNamesTheWayOut() throws {
        let node = TestNode { r in r.method == "DELETE" ? .init(405, "{\"error\": \"Method Not Allowed\"}") : .init(404, "{}") }
        defer { node.stop() }
        let args = ["cancel-pending", seed, genesis, "--genesis", T.rep("cd", 32), "--timestamp", "1700000000", "--api", node.url]
        var (rc, out, err) = T.cli(args)
        XCTAssertEqual(rc, 6, out); XCTAssertEqual(T.i64(T.json(out)["http_code"]), 405); XCTAssertEqual(err, "")
        XCTAssertTrue(T.s(T.json(out), "hint").hasPrefix("this address takes no cancel (a gateway passes only GET and POST): give the API of the node"), out)
        XCTAssertEqual(node.requests.map { $0.method + " " + $0.path }, ["DELETE /api/v1/transactions/pending/" + genesis])
        (rc, out, err) = T.cli(args + ["--verbose"])
        XCTAssertEqual(rc, 6)
        XCTAssertEqual(err, "Hint: this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080\n")
    }

    /// cli-contract.md 7: a port refuses a plus sign before a number and a space around it. The C++ tools take both, so these are
    /// no cases of cli.json; a number that is no number in --json-input is a usage error, never an internal one.
    func testANumberIsDigitsOnly() throws {
        let off = ["--genesis", genesis, "--timestamp", "1700000000", "--offline"]
        let held = ["--escrow-approver", to, "--escrow-timeout"]
        func refused(_ args: [String], stdin: String = "", _ what: String) {
            let (rc, out, _) = T.cli(args, stdin: stdin)
            XCTAssertEqual(rc, 2, "\(what): \(out)"); XCTAssertEqual(T.s(T.json(out), "error_class"), "usage", "\(what): \(out)")
        }
        let first: [[String]] = [["send-zbc", seed, to, "5", "--fee", "+5"], ["send-zbc", seed, to, "5", "--fee", " 5"], ["send-zbc", seed, to, "5", "--fee", "5 "], ["send-zbc", seed, to, "+5"],
                                 ["send-zbc", seed, to, " 5 "], ["send-zbc", seed, to, "5", "+7"], ["send-zbc", seed, to, "5", " 7"], ["mint-token", seed, "+7", "1"], ["mint-token", seed, " -7", "1"],
                                 ["send-zbc", seed, to, "5"] + held + ["+1800000000"], ["send-zbc", seed, to, "5"] + held + ["1800000000", "--escrow-commission", " 1"]]
        for args in first { refused(args + off, "\(args.dropFirst(2))") }
        let js: [(String, Any)] = [("sender_privkey", seed), ("recipient", to), ("amount", "5")]
        func with(_ more: [(String, Any)]) -> String { var f = js; Fields.merge(&f, more); return T.dumps(f) }
        func esc(_ k: String, _ x: Any) -> [(String, Any)] { var e: [(String, Any)] = [("approver", to), ("timeout", 1800000000)]; Fields.put(&e, k, x); return [("escrow", e)] }
        let fields: [[(String, Any)]] = [[("fee", "+5")], [("fee", " 5")], [("amount", " 5")], [("amount", "+5")], [("timestamp", "+1700000000")], esc("timeout", "+1800000000"),
                                         esc("timeout", " 1800000000"), esc("commission", "7 "), esc("commission", ""), esc("timeout", JSON.number("1000000000.0")),
                                         esc("timeout", JSON.number("1e9")), esc("timeout", true), [("fee", JSON.null)], [("fee", JSON.number("5.5"))]]
        for more in fields { refused(["send-zbc", "--json-input"] + off, stdin: with(more), with(more)) }
        // The digits are 0 to 9 and a line end is a space like any other: a pattern's \d also takes the digits of other scripts,
        // and its $ stands before a last line end too. The C++ tools refuse these forms.
        var count = 0
        for form in ["\u{0661}\u{0662}", "\u{ff11}\u{ff12}", "7\n", "\n7", "7\r"] {
            var runs: [([String], String)] = [(["send-zbc", seed, to, form], ""), (["send-zbc", seed, to, "5", "--fee", form], ""), (["send-zbc", seed, to, "5", form], ""),
                                              (["send-zbc", seed, to, "5", "--timeout", form], ""), (["send-zbc", seed, to, "5"] + held + [form], ""),
                                              (["send-zbc", seed, to, "5"] + held + ["1800000000", "--escrow-commission", form], ""), (["mint-token", seed, form, "1"], ""),
                                              (["mint-token", seed, "7", form], ""), (["set-split-policy", seed, to + "=" + form], "")]
            for more in [[("fee", form)], [("amount", form)], [("timestamp", form)], esc("timeout", form), esc("commission", form)] as [[(String, Any)]] {
                runs.append((["send-zbc", "--json-input"], with(more)))
            }
            for (args, stdin) in runs {
                refused(args + off, stdin: stdin, "\(args.first!) \(form.debugDescription) \(stdin)")
                count += 1
            }
            refused(["send-zbc", seed, to, "5", "--timestamp", form, "--genesis", genesis, "--offline"], "--timestamp \(form.debugDescription)")
        }
        XCTAssertEqual(count, 70)
        for form in ["\u{0661}\u{0662}", "\u{ff11}\u{ff12}"] {   // a line of a batch
            XCTAssertThrowsError(try Commands.readBatch("send-zbc-batch", name: "pay.csv", content: Array("\(to),\(form)\n".utf8))) { XCTAssertTrue($0 is ToolError) }
        }
        for bad in [T.rep("ab", 31) + "a\n", T.rep("ab", 31) + "\na"] {   // the same of a key: 63 hex characters and a line end are no 64
            refused(["send-zbc", bad, to, "5"] + off, "a key that ends in a line end")
        }
        let escrow: [(String, Any)] = [("approver", to), ("timeout", "1800000000"), ("commission", 0)]
        let taken: [([String], String)] = [(["send-zbc", seed, to, "5", "7"], ""), (["mint-token", seed, "-7", "1", "--fee", "0"], ""),
                                           (["send-zbc", "--json-input"], with([("fee", "7"), ("escrow", escrow)]))]
        for (args, stdin) in taken {
            let (rc, out, _) = T.cli(args + off, stdin: stdin)
            XCTAssertEqual(rc, 0, out)
        }
        XCTAssertTrue(Body.digitsOnly("0123456789")); XCTAssertTrue(Body.digitsOnly("-7", minus: true))
        for no in ["", "-", "-7", "+7", " 7", "7 ", "7\n", "\u{0667}", "1.0", "1e3", "0x10"] { XCTAssertFalse(Body.digitsOnly(no), no.debugDescription) }
    }

    /// api.md: an answer is read up to 4 MiB; a longer one is an error of its own, exit 3, whatever the route and the status.
    func testAnAnswerOfANodeIsReadUpTo4MiB() throws {
        XCTAssertEqual(Client.answerLimit, 4 * 1024 * 1024)
        let info = Array("{\"signing_version\": 2, \"genesis_hash\": \"\(genesis)\"}".utf8)
        let sizes: [String: (Int, Int)] = ["/exact/api/v1/node/info": (200, Client.answerLimit), "/long/api/v1/node/info": (200, Client.answerLimit + 1),
                                           "/refusal/api/v1/node/info": (500, Client.answerLimit + 1), "/long/api/v1/blockchain/estimate-fee": (200, Client.answerLimit + 1)]
        let node = TestNode { r in
            guard let (status, size) = sizes[r.route] else { return .init(404, "{}") }
            return .init(status, info + [UInt8](repeating: 32, count: size - info.count))
        }
        defer { node.stop() }
        XCTAssertEqual(try Client(api: node.url + "/exact").signingRule().genesisHash, Enc.unhex(genesis)!)
        for prefix in ["/long", "/refusal"] {
            XCTAssertThrowsError(try Client(api: node.url + prefix).signingRule(), prefix) { e in
                XCTAssertEqual((e as? ToolError)?.code, 3, prefix)
                XCTAssertTrue(T.message(e).contains("longer than 4 MiB"), T.message(e))
            }
        }
        XCTAssertNil(Client(api: node.url + "/long").estimateFee([("type", "1"), ("body_length", "8"), ("message_length", "0")]))   // no answer: the default fee
        let (rc, out, _) = T.cli(["send-zbc", seed, to, "5", "--fee", "1000", "--api", node.url + "/long"])
        let j = T.json(out)
        XCTAssertEqual(rc, 3, out); XCTAssertEqual(T.i64(j["exit_code"]), 3); XCTAssertEqual(T.s(j, "error_class"), "node_unreachable")
        XCTAssertTrue(T.s(j, "error").contains("longer than 4 MiB"), out)
        XCTAssertEqual(node.posted.count, 0)
        let (rc500, out500, _) = T.cli(["send-zbc", seed, to, "5", "--fee", "1000", "--api", node.url + "/refusal"])   // the same of a 500
        XCTAssertEqual(rc500, 3, out500); XCTAssertTrue(T.s(T.json(out500), "error").contains("longer than 4 MiB"), out500)
        XCTAssertEqual(node.posted.count, 0)
        // --timeout bounds each wait on the node, not the whole call: the help says so
        let (_, help, _) = T.cli(["send-zbc", "--help"])
        XCTAssertTrue(help.contains("Bound for each wait on the node"))
        XCTAssertFalse(help.contains("Bound for each HTTP call"))
    }

    /// api.md: an answer that ends before the length its header names was not received: exit 3, whatever part of it arrived and
    /// whether that part can be read as JSON. For the chain: nothing is signed. For the price: no answer. For a submission: unknown.
    func testAnAnswerCutShortIsNoAnswer() throws {
        let info = Array("{\"signing_version\": 2, \"genesis_hash\": \"\(genesis)\"}".utf8), price = Array("{\"minimum_fee\": 5200000}".utf8), taken = Array("{\"status\": \"staging\"}".utf8)
        let node = TestNode { r in
            let parts = r.route.split(separator: "/", maxSplits: 1).map(String.init)
            let cut = parts.first ?? "", route = parts.count > 1 ? parts[1] : ""
            if cut == "empty204" { return .init(204, [], length: 40) }   // an answer that has no body by its status: a length in its header names nothing that is owed
            var status = 404, data = Array("{}".utf8), short = false
            switch route {
            case "api/v1/node/info": status = 200; data = info; short = cut == "cutinfo"
            case "api/v1/blockchain/estimate-fee": status = 200; data = price; short = cut == "cutprice"
            case "api/v1/transactions": status = cut == "cut500" ? 500 : 200; data = taken; short = cut == "cutpost" || cut == "cut500"
            default: break
            }
            return .init(status, data, length: data.count + (short ? 40 : 0))   // then the connection closes: 40 bytes never come
        }
        defer { node.stop() }
        let fee: [(String, String)] = [("type", "1"), ("body_length", "8"), ("message_length", "0")]
        XCTAssertEqual(try Client(api: node.url + "/whole").signingRule().genesisHash, Enc.unhex(genesis)!)
        XCTAssertEqual(Client(api: node.url + "/whole").estimateFee(fee), 5200000)
        XCTAssertEqual(code { _ = try Client(api: node.url + "/cutinfo").signingRule() }, 3)
        XCTAssertNil(Client(api: node.url + "/cutprice").estimateFee(fee))   // no answer: the default fee
        for cut in ["cutpost", "cut500"] {
            XCTAssertThrowsError(try Client(api: node.url + "/" + cut).submit([]), cut) { e in
                XCTAssertEqual((e as? ToolError)?.code, 3, cut)
                XCTAssertEqual((e as? ToolError)?.field("outcome") as? String ?? "unknown", "unknown", cut)
            }
        }
        let empty = try Client(api: node.url + "/empty204").submit([])
        XCTAssertEqual(empty.status, 204); XCTAssertEqual(empty.text, "")
        node.forget()
        let pay = ["send-zbc", seed, to, "5"]
        var (rc, out, err) = T.cli(pay + ["--fee", "1000", "--api", node.url + "/cutinfo"])
        XCTAssertEqual(rc, 3, out); XCTAssertEqual(T.s(T.json(out), "error_class"), "node_unreachable"); XCTAssertEqual(node.posted.count, 0)
        (rc, out, err) = T.cli(pay + ["--api", node.url + "/cutprice", "--genesis", genesis, "--timestamp", "1700000000"])
        XCTAssertEqual(rc, 6, out)   // the default; this stand-in names no hash, so exit 6
        XCTAssertEqual(node.posted.last.map { T.i64($0["fee"]) }, 5000000)
        XCTAssertFalse(err.contains("the node names"))
        for cut in ["cutpost", "cut500"] {
            (rc, out, err) = T.cli(pay + ["--fee", "1000", "--api", node.url + "/" + cut])
            let j = T.json(out)
            XCTAssertEqual(rc, 3, out); XCTAssertEqual(T.s(j, "error_class"), "node_unreachable", out); XCTAssertEqual(T.s(j, "outcome"), "unknown", out)
        }
    }

    /// api.md: NaN, Infinity and -Infinity are no JSON, and neither are bytes that are no UTF-8. A body that holds one is read as
    /// a body that is no JSON at all, whatever else stands in it: it names no chain and no price, refuses nothing and accepts nothing.
    func testAnAnswerThatIsNoJsonIsNoAnswerOfANode() throws {
        let info = "{\"signing_version\": 2, \"genesis_hash\": \"\(genesis)\""
        let odd: [String: [UInt8]] = ["nan": Array("\"x\": NaN".utf8), "inf": Array("\"x\": Infinity".utf8), "ninf": Array("\"x\": -Infinity".utf8),
                                      "utf8": Array("\"x\": \"".utf8) + [0xff, 0xfe] + Array("\"".utf8), "whole": Array("\"x\": 1".utf8)]
        let node = TestNode { r in
            let parts = r.route.split(separator: "/", maxSplits: 2).map(String.init)
            guard parts.count == 3 else { return .init(404, "{}") }
            let place = parts[0], how = parts[1], route = parts[2]
            var status = 404, text = "{\"error\": \"not found\""
            switch route {
            case "api/v1/node/info": status = 200; text = info
            case "api/v1/blockchain/estimate-fee": status = 200; text = "{\"minimum_fee\": 5200000"
            case "api/v1/transactions": status = 400; text = "{\"error\": \"insufficient balance\""
            default: break
            }
            if r.method == "POST" && place == "post200" {
                status = 200; text = "{\"status\": \"staging\", \"transaction_hash\": \"\((try? T.hashOf(r.json)) ?? "")\""
            }
            let mine = place == (route == "api/v1/node/info" ? "info" : route == "api/v1/blockchain/estimate-fee" ? "price" : r.method == "POST" ? place : "")
            return .init(status, Array(text.utf8) + Array(", ".utf8) + odd[mine ? how : "whole"]! + Array("}".utf8))
        }
        defer { node.stop() }
        let pay = ["send-zbc", seed, to, "5", "--timestamp", "1700000000"], known = ["--genesis", genesis]
        let fee: [(String, String)] = [("type", "1"), ("body_length", "8"), ("message_length", "0")]
        XCTAssertEqual(try Client(api: node.url + "/info/whole").signingRule().genesisHash, Enc.unhex(genesis)!)
        XCTAssertEqual(Client(api: node.url + "/price/whole").estimateFee(fee), 5200000)
        XCTAssertEqual(T.cli(pay + ["--fee", "1000", "--api", node.url + "/post200/whole"] + known).0, 0)
        XCTAssertEqual(T.cli(pay + ["--fee", "1000", "--api", node.url + "/post400/whole"] + known).0, 4)   // a node's refusal: insufficient balance
        var taken = 0
        for how in ["nan", "inf", "ninf", "utf8"] {
            node.forget()
            XCTAssertEqual(code { _ = try Client(api: node.url + "/info/" + how).signingRule() }, 3, how)   // the chain: nothing is signed for it
            var (rc, out, err) = T.cli(pay + ["--fee", "1000", "--api", node.url + "/info/" + how])
            XCTAssertEqual(rc, 3, "\(how) \(out)"); XCTAssertEqual(node.posted.count, 0, how)
            taken += 1
            XCTAssertNil(Client(api: node.url + "/price/" + how).estimateFee(fee), how)   // the price: no answer
            (rc, out, err) = T.cli(pay + ["--api", node.url + "/price/" + how] + known)
            XCTAssertEqual(node.posted.last.map { T.i64($0["fee"]) }, 5000000, "\(how) \(out)"); XCTAssertFalse(err.contains("the node names"), how)
            (rc, out, err) = T.cli(pay + ["--fee", "1000", "--api", node.url + "/post400/" + how] + known)   // a 400: in no node's words, so no refusal
            var j = T.json(out)
            XCTAssertEqual(rc, 3, "\(how) \(out)"); XCTAssertEqual(T.s(j, "error_class"), "node_unreachable", how); XCTAssertEqual(T.s(j, "outcome"), "unknown", how)
            (rc, out, err) = T.cli(pay + ["--fee", "1000", "--api", node.url + "/post200/" + how] + known)   // a 200 with the hash: names no transaction
            j = T.json(out)
            XCTAssertEqual(rc, 6, "\(how) \(out)"); XCTAssertEqual(T.s(j, "error_class"), "rejected", how); XCTAssertEqual(T.s(j, "outcome"), "unknown", how)
        }
        XCTAssertEqual(taken, 4)
        // the reader itself
        for text in ["NaN", "[Infinity]", "{\"a\": -Infinity}", "{\"a\": 1,}", "01", "{\"a\": 1} x", "", "'a'"] { XCTAssertNil(JSON.parse(text), text) }
        XCTAssertNil(JSON.parse([0x22, 0xff, 0x22]))
        XCTAssertEqual(JSON.parse("{\"a\": 18446744073709551615}")?["a"]?.uint64, UInt64.max)
        XCTAssertNil(JSON.parse("{\"a\": 18446744073709551616}")?["a"]?.uint64)
        for no in ["-1", "\"5\"", "1e30", "5200000.5", "true", "null"] { XCTAssertNil(JSON.parse("{\"a\": \(no)}")?["a"]?.uint64, no) }
    }

    /// cli-contract.md 2: the node's URL is read by one rule, the C++ tools' own. Another scheme is refused before anything is
    /// asked: the language's own URL library would open a file for file:// and read it as a node's answer.
    func testTheNodeUrlIsHttpOrHttpsAndNothingElse() throws {
        for (url, asked) in [("http://localhost:8080", "http://localhost:8080"), ("https://Node.Example.org/", "https://node.example.org"), ("HTTP://h:80/prefix/", "http://h:80/prefix"),
                             ("node.example.org:8080", "http://node.example.org:8080"), ("nonsense", "http://nonsense"), ("http://[::1]:8080/a", "http://[::1]:8080/a"),
                             ("http://h:00080", "http://h:80"), ("http://h/a/b//", "http://h/a/b")] {
            let r = NodeURL.read(url)
            XCTAssertEqual(r.asked, asked, url); XCTAssertEqual(r.refused, "", url)
        }
        for (url, why) in [("ftp://h", "is neither http:// nor https://"), ("file:///var/lib/node", "is neither http:// nor https://"), ("http://", "names no host"), ("", "names no host"),
                           ("//h", "names no host"), ("http://:80", "names no host"), ("http://h:0", "a port that is not a number"), ("http://h:65536", "a port that is not a number"),
                           ("http://h:", "a port that is not a number"), ("http://h:8o", "a port that is not a number"), ("http://h:\u{0668}\u{0660}", "a port that is not a number"),
                           ("http://u:p@h", "its host part holds"), ("http://h/a?b", "its path holds"), ("http://h/a#b", "its path holds"), ("http://h/a b", "its path holds"),
                           ("http://h\\x", "its host part holds"), ("http://h/a\n", "its path holds"), ("http://[::1", "does not close it"), ("http://[::1]x", "that is not a port"),
                           ("http://[::g]", "a malformed IPv6 address"), ("http://a:1:2", "more than one ':'")] {
            let r = NodeURL.read(url)
            XCTAssertEqual(r.asked, "", url)
            XCTAssertTrue(r.refused.hasPrefix("the node URL " + url + " "), "\(url.debugDescription): \(r.refused)")
            XCTAssertTrue(r.refused.contains(why), "\(url.debugDescription): \(r.refused)")
            XCTAssertEqual(code { _ = try Client(api: url).nodeInfo() }, 2, url.debugDescription)   // the library makes no request for it
        }
        let info = "{\"signing_version\": 2, \"genesis_hash\": \"\(genesis)\"}"
        let pay = ["send-zbc", seed, to, "5", "--fee", "1000"]
        let folder = try T.folder()   // a folder that answers like a node, for a library that opens files
        defer { try? FileManager.default.removeItem(atPath: folder) }
        try FileManager.default.createDirectory(atPath: folder + "/api/v1/node", withIntermediateDirectories: true)
        try info.write(toFile: folder + "/api/v1/node/info", atomically: true, encoding: .utf8)
        XCTAssertEqual(code { _ = try Client(api: "file://" + folder).signingRule() }, 2)
        let (rc, out, _) = T.cli(pay + ["--api", "file://" + folder])
        XCTAssertEqual(rc, 2, out); XCTAssertEqual(T.s(T.json(out), "error_class"), "usage")
        XCTAssertTrue(T.s(T.json(out), "error").contains("is neither http:// nor https://"), out)
        let node = TestNode { r in .init(200, r.path == "/prefix/api/v1/node/info" ? info : "{}") }
        defer { node.stop() }
        // a text without a scheme is a host, asked over http; the path is the API's prefix
        for url in ["127.0.0.1:\(node.port)/prefix", "HTTP://127.0.0.1:\(node.port)/prefix/", "http://127.0.0.1:\(node.port)/prefix"] {
            XCTAssertEqual(try Client(api: url).signingRule().genesisHash, Enc.unhex(genesis)!, url)
        }
    }

    /// api.md: the node is asked for its answer as it is (Accept-Encoding: identity). A gateway with compression on answers a
    /// client that asks for gzip with a Content-Length of the compressed bytes: compared with the bytes after unpacking, a whole
    /// answer looks cut short, an accepted payment is called unknown, a refusal too, and the price counts as not named.
    func testACompressedAnswerIsReadWhole() throws {
        let info = "{\"signing_version\": 2, \"genesis_hash\": \"\(genesis)\"}"
        let node = TestNode { r in
            let parts = r.route.split(separator: "/", maxSplits: 1).map(String.init)
            let how = parts.first ?? "", route = parts.count > 1 ? parts[1] : ""
            var status = 404, text = "{\"error\": \"not found\"}"
            switch route {
            case "api/v1/node/info": status = 200; text = info
            case "api/v1/blockchain/estimate-fee": status = 200; text = "{\"minimum_fee\": 5200000}"
            case "api/v1/transactions" where how == "low": status = 400; text = "{\"error\": \"fee too low\"}"
            case "api/v1/transactions": status = 200; text = "{\"status\": \"staging\", \"transaction_hash\": \"\((try? T.hashOf(r.json)) ?? "")\"}"
            default: break
            }
            // as a gateway does: packed when the request asks for it; "unasked": packed whatever was asked
            let asked = r.header("accept-encoding").lowercased()
            guard asked.contains("gzip") || asked.contains("*") || how.hasPrefix("unasked") else { return .init(status, text) }
            let packed = T.gzip(Array(text.utf8))
            return .init(status, packed, length: packed.count + (how == "unaskedcut" ? 40 : 0), encoding: "gzip")
        }
        defer { node.stop() }
        let pay = ["send-zbc", seed, to, "5", "--timestamp", "1700000000"]
        let fee: [(String, String)] = [("type", "1"), ("body_length", "8"), ("message_length", "0")]
        XCTAssertEqual(try Client(api: node.url + "/ok").signingRule().genesisHash, Enc.unhex(genesis)!)
        XCTAssertEqual(Client(api: node.url + "/ok").estimateFee(fee), 5200000)
        node.forget()
        var (rc, out, err) = T.cli(pay + ["--api", node.url + "/ok"])   // the chain, the price, the payment: three answers
        XCTAssertEqual(rc, 0, out)
        XCTAssertEqual(node.posted.map { T.i64($0["fee"]) }, [5200000], out)
        XCTAssertTrue(err.contains("fee: 5200000 atomic units, the minimum the node names"), err)
        XCTAssertEqual(node.requests.count, 3)
        (rc, out, err) = T.cli(pay + ["--fee", "1000", "--genesis", genesis, "--api", node.url + "/low"])   // a node's refusal stays one
        XCTAssertEqual(rc, 5, out); XCTAssertEqual(T.s(T.json(out), "outcome"), "refused", out); XCTAssertEqual(T.s(T.json(out), "error"), "fee too low")
        XCTAssertEqual(node.requests.map { $0.header("accept-encoding") }, [String](repeating: "identity", count: 4))
        // An answer packed though nobody asked: its Content-Length counts other bytes than those read, so the two are not compared;
        // one that ends before that length is still no answer.
        XCTAssertEqual(try Client(api: node.url + "/unasked").signingRule().genesisHash, Enc.unhex(genesis)!)
        (rc, out, err) = T.cli(pay + ["--api", node.url + "/unasked"])
        XCTAssertEqual(rc, 0, out); XCTAssertEqual(node.posted.last.map { T.i64($0["fee"]) }, 5200000, out)
        node.forget()
        XCTAssertEqual(code { _ = try Client(api: node.url + "/unaskedcut").signingRule() }, 3)
        XCTAssertNil(Client(api: node.url + "/unaskedcut").estimateFee(fee))
        (rc, out, err) = T.cli(pay + ["--fee", "1000", "--api", node.url + "/unaskedcut"])
        XCTAssertEqual(rc, 3, out); XCTAssertEqual(node.posted.count, 0)
        (rc, out, err) = T.cli(pay + ["--fee", "1000", "--genesis", genesis, "--api", node.url + "/unaskedcut"])
        XCTAssertEqual(rc, 3, out); XCTAssertEqual(T.s(T.json(out), "outcome"), "unknown", out)
    }

    /// A number that fits no 64 bits ends the command with an error of the contract, never the program with a signal: an
    /// escrow request's timeout as a node or a file names it, a fee times the lines of a batch; the amounts of a batch that add
    /// up to more are paid without their sum in the answer; and the hour after a timestamp at the end of the range, counted when the submission is already sent.
    func testANumberThatFitsNo64BitsIsAnErrorOfTheContract() throws {
        let folder = try T.folder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let node = TestNode { r in r.method == "POST" ? .init(400, "{\"error\": \"insufficient balance\"}") : .init(404, "{\"error\": \"not found\"}") }
        defer { node.stop() }
        let known = ["--genesis", genesis, "--timestamp", "1700000000"]
        let me = try KeyPair(hex: seed), other = try KeyPair(hex: T.rep("22", 32))
        func request(_ commission: String, _ timeout: String) -> String {
            "{\"escrow_requests\": [{\"id_str\": \"42\", \"status_name\": \"pending\", \"requester_address\": \"\(Enc.hex(other.accountBytes))\", \"proposed_amount\": 5, "
                + "\"approver_address\": \"\(Enc.hex(other.accountBytes))\", \"commission\": \(commission), \"timeout\": \(timeout), \"instruction\": \"x\"}]}"
        }
        for (commission, timeout, want) in [("0", "-9223372036854775808", 1), ("0", "-1", 1), ("-1", "1800000000", 1), ("0", "1800000000", 4)] {
            try request(commission, timeout).write(toFile: folder + "/r.json", atomically: true, encoding: .utf8)
            node.forget()
            let (rc, out, _) = T.cli(["fund-escrow-request", seed, "42", "--request", folder + "/r.json", "--api", node.url] + known)
            XCTAssertEqual(rc, want, "\(commission) \(timeout): \(out)"); XCTAssertEqual(T.i64(T.json(out)["exit_code"]), Int64(want), out)
            XCTAssertEqual(node.posted.count, want == 1 ? 0 : 1, "\(commission) \(timeout)")
        }
        // the question of the price itself, for a caller of the library that builds the escrow
        var o = Cli.Options()
        o.api = node.url
        let io = Cli.Io(stdin: { "" }, stdout: { _ in }, stderr: { _ in }, env: { _ in nil }, isTty: false)
        let held = Escrow(approver: other.address, timeout: Int64.min)
        XCTAssertEqual(code { _ = try Cli.feeOfSize(1, o, Client(api: node.url), me, LE.i64(5), [], 1700000000, held, 5000000, 0, io) }, 2)
        // a batch: the fee for each line times the lines, and the amounts added up
        let most = String(Int64.max)
        try "\(to),1\n\(me.address),2\n".write(toFile: folder + "/p.csv", atomically: true, encoding: .utf8)
        var (rc, out, _) = T.cli(["send-zbc-batch", seed, folder + "/p.csv", "--fee", most, "--genesis", genesis, "--offline"])
        XCTAssertEqual(rc, 2, out); XCTAssertEqual(T.s(T.json(out), "error_class"), "usage", out)
        (rc, out, _) = T.cli(["send-zbc-batch", seed, folder + "/p.csv", "--fee", String(Int64.max / 2), "--genesis", genesis, "--offline"])
        XCTAssertEqual(rc, 0, out); XCTAssertEqual(T.list(T.json(out), "transactions").map { T.i64($0["fee"]) }, [Int64.max - 1])
        try "\(to),\(most)\n\(me.address),\(most)\n".write(toFile: folder + "/p.csv", atomically: true, encoding: .utf8)
        (rc, out, _) = T.cli(["send-zbc-batch", seed, folder + "/p.csv", "--genesis", genesis, "--offline"])
        XCTAssertEqual(rc, 0, out); XCTAssertEqual(T.list(T.json(out), "transactions").count, 1, out)   // each line pays what it says; only the sum has no place
        XCTAssertFalse(out.contains("total_amount"), out)
        (rc, out, _) = T.cli(["send-zbc-batch", seed, folder + "/p.csv", "--genesis", genesis, "--offline", "--verbose"])
        XCTAssertEqual(rc, 0, out); XCTAssertTrue(out.contains("  2" + T.rep(" ", 19) + "-    10000000  signed (offline)"), out)
        try "7,\(to),\(Int64.max - 1)\n7,\(me.address),1\n".write(toFile: folder + "/p.csv", atomically: true, encoding: .utf8)
        (rc, out, _) = T.cli(["transfer-token-batch", seed, folder + "/p.csv", "--genesis", genesis, "--offline"])
        XCTAssertEqual(rc, 0, out); XCTAssertEqual(T.list(T.json(out), "transactions").map { T.i64($0["total_amount"]) }, [Int64.max])
        // a voucher creation the node refuses, signed for the last second there is: the answer stands, without the hour after it
        (rc, out, _) = T.cli(["voucher-create", seed, "2", "10000000", "172800", "--qr-file", folder + "/qr.txt", "--fee", "7", "--genesis", genesis, "--timestamp", most, "--api", node.url])
        let j = T.json(out)
        XCTAssertEqual(rc, 4, out); XCTAssertEqual(T.s(j, "outcome"), "refused", out); XCTAssertTrue(T.s(j, "qr_file_state").hasPrefix("refused: not created"), out)
        XCTAssertNil(j["qr_file_expires"], out); XCTAssertEqual(T.s(j, "qr_file"), folder + "/qr.txt.refused")
        XCTAssertTrue(FileManager.default.fileExists(atPath: folder + "/qr.txt.refused"))
        (rc, out, _) = T.cli(["voucher-create", seed, "2", "10000000", "172800", "--qr-file", folder + "/q2.txt", "--fee", "7", "--api", node.url] + known)
        XCTAssertEqual(rc, 4, out); XCTAssertEqual(T.s(T.json(out), "qr_file_expires"), "2023-11-14 23:13:20 UTC", out)
        XCTAssertEqual(Cli.utc(253402300799, compact: false), "9999-12-31 23:59:59 UTC")
        XCTAssertNil(Cli.utc(Int64(1) << 60, compact: false))   // no calendar holds it
    }

    /// A length written in 2 bytes is the length: a value of 65536 bytes or more is refused, never signed under a length cut to
    /// fit (0000 before 65536 bytes).
    func testALengthOfTwoBytesIsNotCutToFit() throws {
        let off = ["--genesis", genesis, "--timestamp", "1700000000", "--fee", "1000", "--offline"]
        func move(_ bytes: Int) -> (Int, String) {
            let (rc, out, _) = T.cli(["app-move", "--json-input"] + off, stdin: "{\"sender_privkey\": \"\(seed)\", \"app_id\": \"7\", \"move_hex\": \"\(T.rep("ab", bytes))\"}")
            return (rc, out)
        }
        var (rc, out) = move(65535)
        XCTAssertEqual(rc, 0, String(out.prefix(300)))
        let body = T.s(T.json(out)["payload"] as? [String: Any] ?? [:], "transaction_body_bytes")
        XCTAssertEqual(body.count, 2 * (8 + 2 + 65535)); XCTAssertTrue(body.hasPrefix("0700000000000000ffffabab"))
        for bytes in [65536, 65537, 131072] {
            (rc, out) = move(bytes)
            XCTAssertEqual(rc, 2, String(out.prefix(300))); XCTAssertEqual(T.s(T.json(out), "error"), "move_hex is longer than 65535 bytes")
        }
        let (rcParams, said, _) = T.cli(["app-create", "--json-input"] + off,
                                    stdin: "{\"sender_privkey\": \"\(seed)\", \"app_type\": \"17\", \"stake_token\": \"0\", \"stake_amount\": \"5\", \"seats\": \"1\", \"params_hex\": \"\(T.rep("00", 65536))\"}")
        XCTAssertEqual(rcParams, 2, String(said.prefix(300))); XCTAssertEqual(T.s(T.json(said), "error"), "params_hex is longer than 65535 bytes")
        // a text: a name of 65536 bytes is refused whatever speaks first, and the encoder itself refuses it
        let (rcName, outName, _) = T.cli(["issue-token", seed, "TOK", T.rep("n", 65536), "8", "1000", "0"] + off)
        XCTAssertEqual(rcName, 2, String(outName.prefix(300)))
        let field = try XCTUnwrap(Spec.command("issue-token")?.body.first { $0.encoding == "str16" })
        XCTAssertEqual(code { _ = try Body.encodeField(field, [field.from: T.rep("n", 65536)], Body.Context(sender: try KeyPair(hex: seed), files: [:])) }, 2)
        XCTAssertEqual(try Body.encodeField(field, [field.from: "name"], Body.Context(sender: try KeyPair(hex: seed), files: [:])), [4, 0] + Array("name".utf8))
    }

    /// api.md 3c: a multisig's inner fee the node names above the ceiling is refused before anything is signed; at the ceiling
    /// it is paid.
    func testAnInnerFeeAboveTheCeilingIsRefused() throws {
        var price = "500000001"
        let node = TestNode { r in
            if r.method == "POST" { return .init(200, "{\"status\": \"staging\", \"transaction_hash\": \"\((try? T.hashOf(r.json)) ?? "")\"}") }
            return r.route == "/api/v1/blockchain/estimate-fee" && r.query["body_length"] == "8" ? .init(200, "{\"minimum_fee\": \(price)}") : .init(404, "{\"error\": \"not found\"}")
        }
        defer { node.stop() }
        let one = try KeyPair(hex: seed).address
        let args = ["multisig", seed, one + "," + to, "2", "0", seed, to, "1000", "--fee", "7000000", "--timestamp", "1700000123", "--genesis", genesis,
                    "--rule", "multisig_participant_tag=on", "--api", node.url]
        var (rc, out, err) = T.cli(args)
        XCTAssertEqual(rc, 2, out); XCTAssertEqual(node.posted.count, 0)
        XCTAssertTrue(T.s(T.json(out), "error").contains("names a fee of 500000001 atomic units for this transaction of 8 bytes"), out)
        XCTAssertTrue(T.s(T.json(out), "error").contains("give the inner fee if it is meant; nothing was signed"), out)
        price = "500000000"
        (rc, out, err) = T.cli(args)
        XCTAssertEqual(rc, 0, out); XCTAssertEqual(T.i64(T.json(out)["inner_fee"]), 500000000); XCTAssertEqual(node.posted.count, 1)
        XCTAssertTrue(err.contains("the inner fee: 500000000 atomic units"), err)
    }

    /// api.md 2a: a redirect is an answer, never a place to go, whatever the method; its words name where it points.
    func testNoRedirectIsFollowed() throws {
        let info = "{\"signing_version\": 2, \"genesis_hash\": \"\(genesis)\"}"
        let target = TestNode { _ in .init(200, info) }
        defer { target.stop() }
        let node = TestNode { r in .init(307, [], location: target.url + r.path) }
        defer { node.stop() }
        XCTAssertEqual(code { _ = try Client(api: node.url).signingRule() }, 3)
        let (rc, out, _) = T.cli(["send-zbc", seed, to, "5", "--fee", "1000", "--genesis", genesis, "--api", node.url])
        let j = T.json(out)
        XCTAssertEqual(rc, 3, out); XCTAssertEqual(T.s(j, "outcome"), "not_sent", out)
        XCTAssertEqual(T.s(j, "error"), "the API at \(node.url) answered a redirect (HTTP 307 to \(target.url)/api/v1/transactions) and took nothing; give the address it names as --api")
        XCTAssertEqual(target.requests.count, 0, "a redirect was followed")
    }
}
