// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation
import XCTest
@testable import ZBC

/// Nothing is signed that was not said, and nothing that was said is passed over: what the two checks of scripts/ cannot see. Bytes
/// that are no text, a key typed at a terminal, a node's answer of another kind through the library, a length at its limit.
final class SaidAndAnsweredTests: XCTestCase {
    let seed = T.rep("11", 32), genesis = T.rep("ab", 32), key = T.rep("3a7c", 16)
    var to: String { try! KeyPair(hex: T.rep("22", 32)).address }
    var off: [String] { ["--genesis", genesis, "--timestamp", "1700000100", "--offline"] }

    func refusal(_ block: () throws -> Void) -> (code: Int, words: String) {
        do { try block() } catch let e as ToolError { return (e.code, e.message) } catch { return (-1, "\(error)") }
        return (0, "")
    }

    // ---- bytes that are no text

    /// JSON is UTF-8 and whole Unicode (api.md 1): one reader for the five places a JSON text comes from.
    func testHalfOfASurrogatePairAndBadBytesAreNoJson() throws {
        for bad in [[0xff], [0xed, 0xa0, 0x80], [0xc0, 0xaf], [0xf5, 0x80, 0x80, 0x80], [0xe2, 0x82]] as [[UInt8]] {
            XCTAssertNil(JSON.parse(Array("{\"a\": \"".utf8) + bad + Array("\"}".utf8)), "\(bad)")
            XCTAssertNil(Enc.text(bad), "\(bad)")
        }
        XCTAssertEqual(Enc.text(Array("a\u{0}\u{FFFD}\u{1F600}".utf8)), "a\u{0}\u{FFFD}\u{1F600}")
        for bad in ["\"\\ud800\"", "\"\\udc00\"", "\"\\ud800\\ud800\"", "\"\\udc00\\ud800\"", "\"\\ud800x\"", "\"\\ud800\\n\"", "{\"\\ud800\": 1}", "[{\"a\": [\"\\udfff\"]}]"] { XCTAssertNil(JSON.parse(bad), bad) }
        XCTAssertEqual(JSON.parse("\"\\ud83d\\ude00\"")?.string, "\u{1F600}")
        // the last of two members of one name counts
        XCTAssertEqual(JSON.parse("{\"a\": 1, \"b\": 2, \"a\": 3}").map { JSONText.dumps($0) }, "{\"a\": 3, \"b\": 2}")
        // --json-input
        let io = { (all: String?) in Cli.Io(stdin: { all }, stdout: { _ in }, stderr: { _ in }, env: { _ in nil }, isTty: false) }
        var o = Cli.Options()
        o.jsonInput = true
        let r = refusal { _ = try Cli.resolveParams(Spec.command("send-zbc")!.params, [], &o, io(nil), Cli.Input({ nil })) }
        XCTAssertEqual(r.code, 2); XCTAssertEqual(r.words, "Invalid JSON input")
        // a node's answer
        let node = TestNode { r in .init(200, "{\"signing_version\": 2, \"genesis_hash\": \"\(self.genesis)\", \"name\": \"\\ud800\"}") }
        defer { node.stop() }
        XCTAssertEqual(refusal { _ = try Client(api: node.url).signingRule() }.code, 3)
        // a --request file, the answer file of verify-wallet-notice, and the notice in it
        let folder = try T.folder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        try "{\"escrow_requests\": [], \"x\": \"\\ud800\"}".write(toFile: folder + "/f", atomically: true, encoding: .utf8)
        var (rc, out, _) = T.cli(["fund-escrow-request", seed, "42", "--request", folder + "/f"] + off)
        XCTAssertEqual(rc, 2, out); XCTAssertTrue(out.contains("holds no escrow request"), out)
        try "{\"datasets\": [], \"x\": \"\\ud800\"}".write(toFile: folder + "/f", atomically: true, encoding: .utf8)
        (rc, out, _) = T.cli(["verify-wallet-notice", to, folder + "/f"])
        XCTAssertEqual(rc, 10, out); XCTAssertTrue(out.contains("holds no datasets list"), out)
        let row = "{\"property\": \"wallet.release\", \"setter\": \"\(to)\", \"height\": 1, \"value\": \"{\\\"x\\\": \\\"\\\\ud800\\\"}\"}"
        XCTAssertEqual(Fields.get(Helpers.checkWalletNotice(JSON.parse("{\"datasets\": [\(row)]}"), publisher: to, now: 0).fields, "reason") as? String, "the notice is not a JSON object")
    }

    /// An argument, a line of standard input, what is typed at a prompt, a variable: bytes that are no UTF-8 are refused, never read
    /// with other characters in their place, and a variable that holds them is not one that is not set.
    func testBytesThatAreNoTextAreRefusedEverywhere() throws {
        var out = "", asked: [(String, Bool)] = []
        func io(env: [String: String] = [:], typed: [String?] = []) -> Cli.Io {
            out = ""; asked = []
            var left = typed
            return Cli.Io(stdin: { nil }, stdout: { out += $0 }, stderr: { out += $0 }, env: { env[$0] }, isTty: !typed.isEmpty, prompt: { asked.append(($0, $1)); return left.isEmpty ? "" : left.removeFirst() })
        }
        let pay = ["send-zbc", seed, to, "5", "--message"].map { Array($0.utf8) }, rest = off.map { Array($0.utf8) }
        XCTAssertEqual(Cli.run(bytes: pay + [[0x61, 0xc3, 0xa9]] + rest, io()), 0, out)
        XCTAssertEqual(Cli.run(bytes: pay + [[0x61, 0xff, 0x62]] + rest, io()), 2)
        XCTAssertEqual(T.s(T.json(out), "error"), "argument 6 is no UTF-8: nothing was signed")
        XCTAssertEqual(Cli.run(["send-zbc", "-", to, "5"] + off, io(env: ["ZBC_KEY": seed + "\u{FFFD}"])), 2, out)
        XCTAssertEqual(Cli.run(["register-gateway", seed, key, "h", "u", "-"] + off, io()), 2)   // a line of standard input
        XCTAssertTrue(out.contains("standard input is no UTF-8"), out)
        XCTAssertEqual(Cli.run(["sign-message", "--verbose", "--genesis", genesis], io(typed: [seed, nil])), 2)
        XCTAssertTrue(out.contains("Error: what was typed is no UTF-8: nothing was signed\n"), out)
        XCTAssertFalse(out.contains("Signature"), out)
        XCTAssertEqual(asked.map { $0.1 }, [true, false])
        for more in [[], ["--offline"]] {   // ZBC_API: nothing is asked and nothing is signed
            XCTAssertEqual(Cli.run(["send-zbc", seed, to, "5", "--genesis", genesis] + more, io(env: ["ZBC_API": "http://127.0.0.1:9/\u{FFFD}"])), 2, out)
        }
        // the program itself, with such bytes from the system
        let program = T.program(SaidAndAnsweredTests.self)
        let runs: [(String, Int, String)] = [
            ("exec \"$0\" \"$@\" --message \"$(printf 'a\\377b')\"", 2, "is no UTF-8"), ("exec \"$0\" \"$@\" --message ok", 0, "transaction_hash"),
            ("ZOOBC_GENESIS_HASH=\"$(printf '\(genesis)\\377')\" exec \"$0\" send-zbc \"$2\" \"$3\" 5 --fee 5 --api http://127.0.0.1:9", 2, "--genesis must be the 64-hex genesis block hash"),
            ("export ZBC_API=\"$(printf 'http://127.0.0.1:9/\\377')\"; exec \"$0\" \"$@\"", 2, "--api: the node URL"),
            ("printf '{\"sender_privkey\":\"\(seed)\",\"message\":\"a\\377b\"}' | \"$0\" sign-message --json-input --genesis \(genesis)", 2, "Invalid JSON input"),
            ("printf 'a\\377b\\n' | \"$0\" register-gateway \"$2\" \(genesis) h u - --genesis \(genesis) --offline", 2, "standard input is no UTF-8")]
        for (script, want, words) in runs {
            let (rc, out, err) = try T.shell(script, program, ["send-zbc", seed, to, "5"] + off)
            XCTAssertEqual(rc, want, "\(script)\n\(out)\(err)"); XCTAssertTrue(out.contains(words), "\(script)\n\(out)\(err)")
        }
    }

    /// A name with a NUL in it names no file: the system would open the one whose name ends there.
    func testAFileNameWithANulNamesNoFile() throws {
        let folder = try T.folder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        try "\(to),5\n".write(toFile: folder + "/p", atomically: true, encoding: .utf8)
        for (name, want) in [(folder + "/p", 0), (folder + "/p\\u0000.csv", 2), ("file://" + folder + "/p", 2)] {
            let (rc, out, _) = T.cli(["send-zbc-batch", "--json-input"] + off, stdin: "{\"sender_privkey\": \"\(seed)\", \"file\": \"\(name)\"}")
            XCTAssertEqual(rc, want, out)
        }
    }

    /// A pipe is read as a regular file is: a FIFO, /dev/stdin, the shell's <(...). A folder is none.
    func testAFileMayBeAPipe() throws {
        let folder = try T.folder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        let program = T.program(SaidAndAnsweredTests.self), lines = "\(to),5\n\(to),7\n"
        try lines.write(toFile: folder + "/p", atomically: true, encoding: .utf8)
        func pay(_ script: String) throws -> (Int, String) { let r = try T.shell("cd \(folder); " + script, program, [seed] + off); return (r.0, r.1) }
        let run = "\"$0\" send-zbc-batch \"$1\" FILE \"$2\" \"$3\" \"$4\" \"$5\" \"$6\""
        func with(_ file: String) -> String { run.replacingOccurrences(of: "FILE", with: file) }
        let (code, regular) = try pay(with("p"))
        XCTAssertEqual(code, 0, regular)
        let hash = try XCTUnwrap(regular.range(of: "\"transaction_hash\": *\"[0-9a-f]{64}\"", options: .regularExpression).map { String(regular[$0]) }, regular)
        for script in ["cat p | " + with("/dev/stdin"), "mkfifo f; cat p >f & " + with("f")] {
            let (rc, out) = try pay(script)
            XCTAssertEqual(rc, 0, out); XCTAssertTrue(out.contains(hash), out)
        }
        XCTAssertTrue(try pay(with("/dev/null")).1.contains("no payments in the file"))
        XCTAssertNil(Files.read(folder)); XCTAssertNil(Files.read(folder + "/none"))
        // more than one piece of it
        let long = [UInt8](repeating: 7, count: 300_001)
        try Data(long).write(to: URL(fileURLWithPath: folder + "/long"))
        XCTAssertEqual(Files.read(folder + "/long"), long)
    }

    /// U+200B is no blank: with it around, the JSON is no JSON and a key on standard input is no key.
    func testAZeroWidthSpaceIsNoBlank() throws {
        let pay = T.dumps([("sender_privkey", seed), ("recipient", to), ("amount", 5)])
        for (text, want) in [(pay, 0), (" \t\r\n" + pay + "\r\n ", 0), (pay + "\u{200B}", 2), ("\u{200B}" + pay, 2), ("\u{200B}", 2)] {
            let (rc, out, _) = T.cli(["send-zbc", "--json-input"] + off, stdin: text)
            XCTAssertEqual(rc, want, out)
            if want != 0 { XCTAssertEqual(T.s(T.json(out), "error"), "Invalid JSON input") }
        }
        for (after, want) in [("", 0), (" \t\r\n", 0), ("\u{200B}", 2)] {
            let (rc, out, _) = T.cli(["link-account", seed, "-", "100"] + off, stdin: T.rep("22", 32) + after + "\n")
            XCTAssertEqual(rc, want, out)
        }
        XCTAssertTrue(NodeProof.isText(" \t" + NodeProof.word)); XCTAssertFalse(NodeProof.isText("\u{200B}" + NodeProof.word))
        // what is dropped at both ends, one by one
        for u in (0...0xffff).compactMap({ Unicode.Scalar(UInt32($0)) }) {
            let blank = (9...13).contains(u.value) || (0x1c...0x20).contains(u.value) || [0x85, 0xa0, 0x1680, 0x2028, 0x2029, 0x202f, 0x205f, 0x3000].contains(u.value) || (0x2000...0x200a).contains(u.value)
            XCTAssertEqual("\(u)x\(u)".withoutBlanksAround == "x", blank, String(u.value, radix: 16))
        }
    }

    // ---- a terminal

    /// Which questions of --verbose are asked as secrets: a private key and a voucher's QR text, and nothing else.
    func testTheSecretsAskedAtAPrompt() {
        for def in Spec.commands {
            var asked: [Bool] = []
            let io = Cli.Io(stdin: { "" }, stdout: { _ in }, stderr: { _ in }, env: { _ in nil }, isTty: true, prompt: { asked.append($1); return "x" })
            var o = Cli.Options()
            o.verbose = true
            _ = refusal { _ = try Cli.resolveParams(def.params, [], &o, io, Cli.Input(io.stdin)) }
            XCTAssertEqual(asked, def.params.map { ["privkey", "voucher"].contains($0.kind) }, def.command)
        }
    }

    /// The program at a terminal: nothing of a voucher's QR text or a key is shown while it is typed, and the terminal shows what is
    /// typed again afterwards, also when the run is ended while it waits, at whatever moment.
    func testASecretTypedAtATerminalIsNotShown() throws {
        let program = T.program(SaidAndAnsweredTests.self), qr = "ZBCV1:ABABABAB:" + key.uppercased()
        // a pair of terminal ends; the module of the C library does not name the function everywhere
        typealias OpenPty = @convention(c) (UnsafeMutablePointer<Int32>, UnsafeMutablePointer<Int32>, UnsafeMutablePointer<CChar>?, UnsafeRawPointer?, UnsafeRawPointer?) -> Int32
        let openTerminal = unsafeBitCast(try XCTUnwrap(dlsym(dlopen(nil, RTLD_NOW), "openpty")), to: OpenPty.self)
        func run(_ args: [String], typed: String, signal: Int32 = 0) throws -> (hidden: Bool, after: Bool, shown: String, said: String, status: Int32) {
            var terminal: Int32 = -1, person: Int32 = -1
            XCTAssertEqual(openTerminal(&terminal, &person, nil, nil, nil), 0)
            defer { close(terminal); close(person) }
            func echo() -> Bool { var t = termios(); return tcgetattr(person, &t) == 0 && t.c_lflag & tcflag_t(ECHO) != 0 }
            XCTAssertTrue(echo())
            let p = Process(), said = Pipe()
            p.executableURL = URL(fileURLWithPath: program); p.arguments = args; p.environment = [:]
            p.standardInput = FileHandle(fileDescriptor: person, closeOnDealloc: false); p.standardOutput = said; p.standardError = said
            try p.run()
            let until = Date().addingTimeInterval(20)
            while echo() && p.isRunning && Date() < until {}   // no pause: a signal has to reach the program as early as it can
            let hidden = !echo()
            if signal != 0 { kill(p.processIdentifier, signal) } else { _ = Array(typed.utf8).withUnsafeBytes { write(terminal, $0.baseAddress, $0.count) } }
            let all = said.fileHandleForReading.readDataToEndOfFile()
            p.waitUntilExit()
            _ = fcntl(terminal, F_SETFL, O_NONBLOCK)
            var buffer = [UInt8](repeating: 0, count: 4096)
            let n = read(terminal, &buffer, buffer.count)
            return (hidden, echo(), String(decoding: buffer.prefix(max(0, n)), as: UTF8.self), String(decoding: all, as: UTF8.self), p.terminationStatus)
        }
        let claim = ["voucher-claim", "-", to, "--genesis", T.rep("cd", 32)]
        for (args, typed, words) in [(claim, qr + "\n", "this voucher is for another network"), (["voucher-claim", "--verbose", "--genesis", T.rep("cd", 32)], qr + "\n" + to + "\n", "this voucher is for another network"),
                                     (["sign-message", "--verbose", "--genesis", genesis], key + "\nhello\n", "Signature: ")] {
            let r = try run(args, typed: typed)
            XCTAssertTrue(r.hidden, "\(args)"); XCTAssertTrue(r.after, "\(args)")
            XCTAssertTrue(r.said.contains(words), r.said)
            XCTAssertFalse((r.shown + r.said).lowercased().contains(key), "\(args): \(r.shown)\(r.said)")
        }
        for signal in [SIGTERM, SIGINT, SIGHUP, SIGQUIT] {
            for _ in 0..<10 {
                let r = try run(claim, typed: "", signal: signal)
                XCTAssertTrue(r.hidden); XCTAssertTrue(r.after, "signal \(signal): the terminal is left showing nothing of what is typed")
                XCTAssertEqual(r.status, signal); XCTAssertTrue(r.said.hasSuffix("\n"), r.said)
            }
        }
    }

    // ---- a node's answer of another kind, through the library

    func testTheLatestBlockIsOfItsKind() throws {
        var answer = "", status = 200
        let node = TestNode { _ in .init(status, answer) }
        defer { node.stop() }
        let client = Client(api: node.url), h = genesis
        for (text, height) in [("{\"block_hash\": \"\(h)\", \"height\": 0}", 0), ("{\"block_hash\": \"\(h)\", \"height\": 4294967295}", 4294967295),
                               ("{\"block_hash\": \"\", \"hash\": \"\(h)\", \"height\": 7}", 7), ("{\"block_hash\": null, \"hash\": \"\(h)\", \"height\": 7}", 7)] as [(String, UInt32)] {
            answer = text
            let b = try client.latestBlock()
            XCTAssertEqual(b.height, height, text); XCTAssertEqual(Enc.hex(b.hash), h, text)
        }
        let heights = ["4294967296", "-1", "1.0", "1e2", "true", "\"5\"", "null", "[5]", "9223372036854775808", "18446744073709551621"].map { "{\"block_hash\": \"\(h)\", \"height\": \($0)}" }
        for text in heights + ["{\"block_hash\": \"\(h)\"}", "{\"height\": 5}", "{\"block_hash\": 5, \"hash\": \"\(h)\", \"height\": 5}", "{\"block_hash\": \"abcd\", \"height\": 5}", "[]", "5", "no JSON",
                               "{\"block_hash\": \"\(h)\", \"height\": 5, \"x\": \"\\ud800\"}"] {
            answer = text
            let r = refusal { _ = try client.latestBlock() }
            XCTAssertEqual(r.code, 1, text); XCTAssertEqual(r.words, "Failed to fetch latest block from " + node.url, text)
        }
        answer = "{\"block_hash\": \"\(h)\", \"height\": 5}"; status = 500
        XCTAssertEqual(refusal { _ = try client.latestBlock() }.code, 1)
        XCTAssertEqual(refusal { _ = try Client(api: "http://127.0.0.1:9").latestBlock() }.code, 3)
    }

    func testWhatIsSignedFromAnAnswerIsOfItsKind() throws {
        // which node keys a chain has: only a text that is not empty says so
        for (kind, want) in [("\"ed25519\"", true), ("\"\"", nil), ("true", nil), ("5", nil), ("[\"x\"]", nil), ("null", nil)] as [(String, Bool?)] {
            XCTAssertEqual(NodeKeys.typedNodeKeys(JSON.parse("{\"node_key_type\": \(kind)}")), want, kind)
        }
        // the fee a node names: the first member that is there, from 0 to 2^63 - 1
        let members = ["claim_declare_fee", "claim_allowance"]
        for (text, want) in [("{\"claim_declare_fee\": 0, \"claim_allowance\": 5}", 0), ("{\"claim_allowance\": 9223372036854775807}", Int64.max)] as [(String, Int64)] {
            XCTAssertEqual(try Commands.namedFee(JSON.parse(text)!, members, about: "voucher"), want, text)
        }
        for text in ["{}", "{\"claim_declare_fee\": \"5\", \"claim_allowance\": 5}", "{\"claim_declare_fee\": 1.5}", "{\"claim_declare_fee\": -1}", "{\"claim_declare_fee\": 9223372036854775808}", "{\"claim_declare_fee\": true}"] {
            let r = refusal { _ = try Commands.namedFee(JSON.parse(text)!, members, about: "voucher") }
            XCTAssertEqual(r.code, 1, text); XCTAssertEqual(r.words, "the node's answer about the voucher is not the expected JSON", text)
        }
        // the holder of a list: hex of 1 to 255 bytes
        XCTAssertEqual(try Commands.answeredHolder(.string(T.rep("ab", 255))).count, 255)
        for bad in [nil, .string(""), .string("abc"), .string("xy"), .string(T.rep("ab", 256)), .number("5"), .null] as [JSON?] {
            XCTAssertEqual(refusal { _ = try Commands.answeredHolder(bad) }.words, "the node's answer about the list is not the expected JSON")
        }
        // a voucher that is passed over counts too
        var list = ""
        let node = TestNode { _ in .init(200, list) }
        defer { node.stop() }
        let good = "{\"create_tx_id\": \"7\", \"status\": \"open\", \"blocks_left\": 9, \"claimable\": true, \"amount\": 5}"
        list = "{\"vouchers\": [\(good)]}"
        XCTAssertEqual(try Commands.openVouchers(Client(api: node.url), claimKey: Enc.unhex(key)!, createTxId: "7").count, 1)
        XCTAssertEqual(refusal { _ = try Commands.openVouchers(Client(api: node.url), claimKey: Enc.unhex(key)!, createTxId: "07") }.code, 6)
        for bad in ["5", "null", "{}", "{\"create_tx_id\": 8}", "{\"create_tx_id\": \"abc\"}", "{\"create_tx_id\": \"9223372036854775808\"}", "{\"create_tx_id\": \"8\", \"claimable\": 1}"] {
            list = "{\"vouchers\": [\(good), \(bad)]}"
            XCTAssertEqual(refusal { _ = try Commands.openVouchers(Client(api: node.url), claimKey: Enc.unhex(key)!, createTxId: "7") }.code, 1, bad)
        }
    }

    /// The wallet's notice: a row whose height is no whole number from 0 to 2^63 - 1 does not count, and no height is cut.
    func testANoticeAtAHeightThatIsNoneDoesNotCount() {
        for height in ["18446744073709551621", "9223372036854775808", "-1", "1.0", "\"5\"", "true", "null"] {
            let rows = "{\"datasets\": [{\"property\": \"wallet.release\", \"setter\": \"\(to)\", \"height\": \(height), \"value\": \"{}\"}]}"
            XCTAssertEqual(Helpers.checkWalletNotice(JSON.parse(rows), publisher: to, now: 0).verdict, "none", height)
        }
    }

    /// api.md 1: the forms of an answer's end. An answer without its end is none; an interim answer is none, and the one after it counts.
    func testTheEndOfAnAnswer() throws {
        let info = "{\"signing_version\": 2, \"genesis_hash\": \"\(genesis)\"}", size = info.utf8.count, hex = String(size, radix: 16)
        let ok = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\n"
        var raw = ""
        let node = TestNode { _ in .init(raw: raw) }
        defer { node.stop() }
        let whole = ok + "Content-Length: \(size)\r\n\r\n" + info, chunk = ok + "Transfer-Encoding: chunked\r\n\r\n" + hex + "\r\n" + info + "\r\n"
        let chunkedAnd = { (length: String) in chunk.replacingOccurrences(of: "\r\n\r\n", with: "\r\nContent-Length: \(length)\r\n\r\n") + "0\r\n\r\n" }   // its chunks count, not the length
        #if canImport(FoundationNetworking)
        let both = [chunkedAnd("\(size + 9)"), chunkedAnd(T.rep("9", 23))], noEnd = [chunk]
        #else
        // Apple's URLSession decides these two itself and says no word about it: an answer with a coding and a length is refused (the outcome
        // is unknown then), and a chunked answer that ends after a whole chunk is whole
        let both: [String] = [], noEnd: [String] = []
        #endif
        for good in both + [whole, chunk + "0\r\n\r\n", ok + "\r\n" + info, "HTTP/1.1 100 Continue\r\n\r\n" + whole, "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\nContent-Length: 3\r\n\r\n" + whole,
                     chunk + "0\r\nX-After: 1\r\nContent-Length: 5\r\nHTTP/1.1: 500\r\n\r\n"] {
            raw = good
            XCTAssertEqual(try Client(api: node.url).signingRule().genesisHash, Enc.unhex(genesis)!, good.debugDescription)
        }
        for bad in noEnd + [ok + "Content-Length: \(size + 1)\r\n\r\n" + info, ok + "Content-Length: 9223372036854775808\r\n\r\n" + info, ok + "Content-Length: \(T.rep("9", 23))\r\n\r\n" + info, chunk + "0\r\n", ok + "Transfer-Encoding: chunked\r\n\r\nfff\r\n" + info, ok + "Transfer-Encoding: gzip\r\n\r\n" + info, ok + "Transfer-Encoding: gzip, chunked\r\n\r\n" + hex + "\r\n" + info + "\r\n0\r\n\r\n", "HTTP/1.1 100 Continue\r\n\r\n", ""] {
            raw = bad
            node.forget()
            XCTAssertEqual(refusal { _ = try Client(api: node.url).signingRule() }.code, 3, bad.debugDescription)
            #if canImport(FoundationNetworking)
            XCTAssertEqual(node.requests.count, 1, "a request is made once: " + bad.debugDescription)
            #else
            XCTAssertGreaterThan(node.requests.count, 0, bad.debugDescription)   // Apple's URLSession asks again for what is only read; never for what is sent (posted, below)
            #endif
        }
    }

    /// api.md 2a: "not sent" is only what never connected. An answer that is no HTTP came after the whole request: a node may have it.
    func testAnAnswerThatIsNoHttpLeavesTheOutcomeUnknown() throws {
        var raw = ""
        let node = TestNode { _ in .init(raw: raw) }
        defer { node.stop() }
        let folder = try T.folder()
        defer { try? FileManager.default.removeItem(atPath: folder) }
        try "\(to),5\n".write(toFile: folder + "/p", atomically: true, encoding: .utf8)
        let rest = ["--fee", "5", "--genesis", genesis, "--api"], nobody = "http://127.0.0.1:9"
        for bytes in ["moved\n", "HTTP/7.7 200 OK\r\n\r\n", "HTTP/1.7 200 OK\r\n\r\n", "\u{0}\u{1}\u{2}"] {
            raw = bytes
            node.forget()
            var (rc, out, _) = T.cli(["send-zbc", seed, to, "5"] + rest + [node.url])
            XCTAssertEqual(rc, 3, bytes.debugDescription + out.debugDescription); XCTAssertEqual(T.s(T.json(out), "outcome"), "unknown", out)
            (rc, out, _) = T.cli(["send-zbc-batch", seed, folder + "/p"] + rest + [node.url])
            XCTAssertEqual(rc, 3, bytes.debugDescription + out.debugDescription); XCTAssertTrue(out.contains("unknown (check /status)"), out); XCTAssertTrue(out.contains("\"transaction_bytes\""), out)
            XCTAssertEqual(node.posted.count, 2, "the node read both of them")
            // URLSession, which is asked where libcurl is not found
            if case .neverConnected(let why)? = Taker.ask("POST", URL(string: node.url)!, [], [1], seconds: 5).failure { XCTFail("\(bytes): \(why)") }
        }
        XCTAssertEqual(T.s(T.json(T.cli(["send-zbc", seed, to, "5"] + rest + [nobody]).1), "outcome"), "not_sent")
        guard case .neverConnected? = Taker.ask("POST", URL(string: nobody)!, [], [1], seconds: 5).failure else { return XCTFail("nobody answers there") }
    }

    // ---- lengths and numbers at their field's limit

    func testALengthIsNeverCut() throws {
        func issue(_ symbol: Int, _ name: Int) -> (Int, String) {
            let token: [(String, Any)] = [("sender_privkey", seed), ("symbol", T.rep("S", symbol)), ("name", T.rep("n", name)), ("decimals", "8"), ("supply", "1000"), ("backing", "0"), ("flags", "9")]
            let (rc, out, _) = T.cli(["issue-token", "--json-input", "--fee", "1000"] + off, stdin: T.dumps(token))
            return (rc, out)
        }
        var (rc, out) = issue(3, 65535)
        XCTAssertEqual(rc, 0, String(out.prefix(300)))
        XCTAssertTrue(T.s(T.json(out)["payload"] as? [String: Any] ?? [:], "transaction_body_bytes").contains("ffff" + T.rep("6e", 65535)))
        for (symbol, name, which) in [(3, 65536, "name"), (65536, 3, "symbol"), (3, 131072, "name")] {
            (rc, out) = issue(symbol, name)
            XCTAssertEqual(rc, 2); XCTAssertEqual(T.s(T.json(out), "error"), which + " is longer than 65535 bytes")
        }
        // every encoding of the table that writes a length of one or two bytes, and every number that has less than four
        let ctx = Body.Context(sender: try KeyPair(hex: seed))
        var seen = Set<String>()
        for f in Spec.commands.flatMap({ $0.body }) {
            let (fits, not): (String, String)
            switch f.encoding {
            case "str8": (fits, not) = (T.rep("a", 255), T.rep("a", 256))
            case "str16": (fits, not) = (T.rep("a", 65535), T.rep("a", 65536))
            case "hex16": (fits, not) = (T.rep("ab", 65535), T.rep("ab", 65536))
            case "u8": (fits, not) = ("255", "256")
            case "u16le": (fits, not) = ("65535", "65536")
            default: continue
            }
            seen.insert(f.encoding)
            XCTAssertNoThrow(try Body.encodeField(f, [f.from: fits], ctx), f.name)
            XCTAssertEqual(refusal { _ = try Body.encodeField(f, [f.from: not], ctx) }.code, 2, f.name)
        }
        XCTAssertTrue(seen.isSuperset(of: ["str16", "hex16", "u8"]), "\(seen)")
    }

    // ---- a batch file, through the library

    func testABatchFileOfASpreadsheet() throws {
        func read(_ text: String, _ command: String = "send-zbc-batch") throws -> [Commands.BatchAction] {
            Typed.forget()
            return try Commands.readBatch(command, name: "f", content: Array(text.utf8))
        }
        let acts = try read("\u{FEFF}# a list\r\n\"\(to)\",\"250\"\r\n\(to),1\r\n")
        XCTAssertEqual(acts.map { $0.amount }, [250, 1]); XCTAssertEqual(acts.map { $0.line }, [2, 3])
        XCTAssertEqual(try read("\u{FEFF}\"7\"\t\"\(to)\"\t\"9\"", "transfer-token-batch").map { $0.token }, [7])
        for bad in ["\u{FEFF}\u{FEFF}\(to),1", "\(to),1\n\u{FEFF}\(to),1", "\(to),\"1", "\(to),\"\"", "\(to),\"1,000\"", "\(to),\"\"1\"\""] { XCTAssertEqual(refusal { _ = try read(bad) }.code, 2, bad) }
        // a key with a blank in it, by the library alone: the line's number and its form, and nothing of the line
        let tail = "; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key"
        let parts = [String(key.prefix(30)), String(key.dropFirst(30))]
        for line in ["\(to),\(parts[0]) \(parts[1])", "\(parts[0])\t\(parts[1])", "\(parts[0]) \(parts[1]),5"] {
            let r = refusal { _ = try read("# x\n" + line) }
            XCTAssertEqual(r.code, 2); XCTAssertEqual(r.words, "f line 2: expected recipient,amount" + tail, line)
        }
        XCTAssertEqual(refusal { _ = try read("7,\(parts[0]) \(parts[1])", "transfer-token-batch") }.words, "f line 1: expected token_id,recipient,amount" + tail)
        let eth = "0x" + T.rep("ab", 20)   // 49 hex characters in a row without the blank, and a good line
        XCTAssertEqual(try read(eth + " 123456789").map { $0.amount }, [123456789])
        Typed.forget()
    }
}
