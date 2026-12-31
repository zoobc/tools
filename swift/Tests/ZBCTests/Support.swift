// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation
import XCTest
@testable import ZBC

/// What the tests share: the vectors, the command line run in this process, and a node that answers what a test tells it to.
enum T {
    static let root = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
    static let vectorsDir = root.appendingPathComponent("spec").appendingPathComponent("vectors")

    static func load(_ name: String) throws -> [String: Any] {
        try JSONSerialization.jsonObject(with: Data(contentsOf: vectorsDir.appendingPathComponent(name))) as! [String: Any]
    }
    static func list(_ o: [String: Any], _ k: String) -> [[String: Any]] { o[k] as? [[String: Any]] ?? [] }
    static func s(_ o: [String: Any], _ k: String) -> String { o[k] as? String ?? "" }
    static func i64(_ v: Any?) -> Int64 { (v as? NSNumber)?.int64Value ?? Int64(v as? String ?? "") ?? 0 }
    static func rep(_ s: String, _ n: Int) -> String { String(repeating: s, count: n) }

    /// The command line, in this process: (exit code, standard output, standard error). The environment is `env` and nothing else.
    static func cli(_ args: [String], stdin: String = "", env: [String: String] = [:]) -> (Int, String, String) {
        var out = "", err = ""
        let io = Cli.Io(stdin: { stdin }, stdout: { out += $0 }, stderr: { err += $0 }, env: { env[$0] }, isTty: false)
        let code = Cli.run(args, io)
        return (code, out, err)
    }
    /// The program itself, as it was built beside the tests.
    static func program(_ of: AnyClass) -> String {
        #if os(macOS)
        let tests = Bundle(for: of).bundleURL
        #else
        let tests = URL(fileURLWithPath: CommandLine.arguments[0])
        #endif
        return tests.resolvingSymlinksInPath().deletingLastPathComponent().appendingPathComponent("zbc-cli").path
    }
    /// A run of the shell: what a test needs to give a program bytes that are no text. `$0` is the program.
    static func shell(_ script: String, _ program: String, _ args: [String]) throws -> (Int, String, String) {
        let p = Process(), out = Pipe(), err = Pipe()
        p.executableURL = URL(fileURLWithPath: "/bin/sh")
        p.arguments = ["-c", script, program] + args
        p.environment = [:]
        p.standardInput = FileHandle.nullDevice; p.standardOutput = out; p.standardError = err
        try p.run()
        let o = out.fileHandleForReading.readDataToEndOfFile(), e = err.fileHandleForReading.readDataToEndOfFile()
        p.waitUntilExit()
        return (Int(p.terminationStatus), String(decoding: o, as: UTF8.self), String(decoding: e, as: UTF8.self))
    }
    static func json(_ text: String) -> [String: Any] { (try? JSONSerialization.jsonObject(with: Data(text.utf8))) as? [String: Any] ?? [:] }
    static func canonical(_ v: Any) -> String { String(decoding: try! JSONSerialization.data(withJSONObject: plain(v), options: [.sortedKeys, .fragmentsAllowed]), as: UTF8.self) }
    /// Ordered pairs and JSON values as what JSONSerialization writes.
    static func plain(_ v: Any) -> Any {
        if let p = v as? [(String, Any)], !p.isEmpty || type(of: v) == [(String, Any)].self { return Dictionary(uniqueKeysWithValues: p.map { ($0.0, plain($0.1)) }) }
        if let j = v as? JSON { return (try? JSONSerialization.jsonObject(with: Data(JSONText.dumps(j).utf8), options: [.fragmentsAllowed])) ?? NSNull() }
        if let d = v as? [String: Any] { return d.mapValues { plain($0) } }
        if let a = v as? [Any] { return a.map { plain($0) } }
        return v
    }
    /// One line of JSON from pairs: what a test gives --json-input.
    static func dumps(_ pairs: [(String, Any)]) -> String { JSONText.dumps(pairs) }

    /// The parameters of a vector. A value that is no text fails the test: nothing is read as empty.
    static func params(_ v: [String: Any], file: StaticString = #filePath, line: UInt = #line) -> [String: String] {
        var out: [String: String] = [:]
        for (k, x) in v["params"] as? [String: Any] ?? [:] {
            guard let text = x as? String else { XCTFail("\(s(v, "name")): the parameter \(k) is no text", file: file, line: line); continue }
            out[k] = text
        }
        return out
    }
    /// The command's own options of a vector, in a fixed order: (name without dashes, value; "" for a flag).
    static func options(_ v: [String: Any]) -> [(String, String)] {
        let o = v["options"] as? [String: Any] ?? [:]
        return o.keys.sorted().map { k -> (String, String) in
            if let text = o[k] as? String { return (k, text) }
            XCTAssertEqual(o[k] as? Bool, true, "\(s(v, "name")): the option \(k) is neither a text nor true")
            return (k, "")
        }
    }
    /// The parameters with the command's own options beside them, under their names with the two dashes, as the CLI passes them.
    static func paramsWithOptions(_ v: [String: Any]) -> [String: String] {
        var p = params(v)
        for (k, x) in options(v) { p["--" + k] = x }
        return p
    }
    /// What a vector adds to the command line: the rules of its description stated as on, --chain, the command's own options.
    static func optionArgs(_ v: [String: Any], _ def: TxDef) -> [String] {
        var args: [String] = []
        for rule in def.rules { args += ["--rule", rule + "=on"] }
        if !s(v, "chain").isEmpty { args += ["--chain", s(v, "chain")] }
        let flags = v["options"] as? [String: Any] ?? [:]
        for (k, x) in options(v) { args += ["--" + k] + (flags[k] is String ? [x] : []) }
        return args
    }
    static func keyOf(_ text: String) throws -> KeyPair { NodeKeys.isKeyText(text) ? try NodeKeys.keyPair(text) : try KeyPair(hex: text) }

    /// The hash of a posted transaction, from its payload: what a node names when it takes it.
    static func hashOf(_ p: [String: Any]) throws -> String {
        var escrow: Escrow? = nil
        if let e = p["escrow"] as? [String: Any] {
            escrow = Escrow(approver: "", commission: i64(e["commission"]), timeout: i64(e["timeout"]), instruction: s(e, "instruction"),
                            approverBytes: Enc.unhex(s(e, "approver_address")) ?? [], escrowRequestId: i64(e["escrow_request_id"]))
        }
        let unsigned = try Transaction.unsignedBytes(type: UInt32(i64(p["transaction_type"])), timestamp: i64(p["timestamp"]), sender: Enc.unhex(s(p, "sender_account_address")) ?? [],
                                                     recipient: Enc.unhex(s(p, "recipient_account_address")) ?? [], fee: i64(p["fee"]), body: Enc.unhex(s(p, "transaction_body_bytes")) ?? [],
                                                     escrow: escrow, message: Enc.unhex(s(p, "message_hex")) ?? [], version: UInt8(i64(p["version"])))
        return Enc.hex(Transaction.hash(unsigned, Enc.unhex(s(p, "signature")) ?? []))
    }

    /// A new empty folder; the caller removes it.
    static func folder() throws -> String {
        let path = NSTemporaryDirectory() + "/zbc-test-" + UUID().uuidString
        try FileManager.default.createDirectory(atPath: path, withIntermediateDirectories: true)
        return path
    }
    /// The bytes as a gzip stream (RFC 1952) of stored blocks: what a gateway with compression on sends, without a compressor.
    static func gzip(_ data: [UInt8]) -> [UInt8] {
        var out: [UInt8] = [0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff]
        var at = 0
        repeat {
            let n = min(65535, data.count - at), last = at + n == data.count
            out += [last ? 1 : 0, UInt8(n & 0xff), UInt8(n >> 8), UInt8(~n & 0xff), UInt8((~n >> 8) & 0xff)] + data[at..<(at + n)]
            at += n
        } while at < data.count
        var crc: UInt32 = 0xffffffff
        for b in data {
            crc ^= UInt32(b)
            for _ in 0..<8 { crc = (crc >> 1) ^ (crc & 1 == 1 ? 0xedb88320 : 0) }
        }
        return out + LE.u32(~crc) + LE.u32(UInt32(truncatingIfNeeded: data.count))
    }
    static func message(_ e: Error) -> String { (e as? ToolError)?.message ?? (e as? Address.Invalid)?.message ?? "\(e)" }
}

#if os(Linux)
private let sockStream = Int32(SOCK_STREAM.rawValue)
#else
private let sockStream = SOCK_STREAM
#endif

/// A node on the loopback address that answers what the test says, one request a connection.
final class TestNode {
    struct Request { let method: String, path: String, body: [UInt8], headers: [String: String]
        /// A header of the request, by its name in lower case; "" when it has none.
        func header(_ name: String) -> String { headers[name] ?? "" }
        /// The path without its query.
        var route: String { String(path.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)[0]) }
        var query: [String: String] {
            var q: [String: String] = [:]
            let parts = path.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false)
            guard parts.count > 1 else { return q }
            for pair in parts[1].split(separator: "&") { let kv = pair.split(separator: "=", maxSplits: 1, omittingEmptySubsequences: false); q[String(kv[0])] = kv.count > 1 ? String(kv[1]) : "" }
            return q
        }
        var json: [String: Any] { (try? JSONSerialization.jsonObject(with: Data(body))) as? [String: Any] ?? [:] }
    }
    /// `length`: the Content-Length the header names when it is not the body's. `encoding`: the Content-Encoding it names.
    /// `raw`: every byte that is sent, head and all.
    struct Answer {
        var status: Int, body: [UInt8], length: Int?, location: String?, encoding: String?, raw: String? = nil
        init(raw: String) { self.init(0, []); self.raw = raw }
        init(_ status: Int, _ body: [UInt8], length: Int? = nil, location: String? = nil, encoding: String? = nil) {
            self.status = status; self.body = body; self.length = length; self.location = location; self.encoding = encoding
        }
        init(_ status: Int, _ text: String) { self.init(status, Array(text.utf8)) }
    }

    let port: Int
    var url: String { "http://127.0.0.1:\(port)" }
    private let fd: Int32
    private let lock = NSLock()
    private var seen: [Request] = []
    /// Every request that arrived, in the order of arrival.
    var requests: [Request] { lock.lock(); defer { lock.unlock() }; return seen }
    var posted: [[String: Any]] { requests.filter { $0.method == "POST" }.map { $0.json } }
    func forget() { lock.lock(); seen = []; lock.unlock() }

    init(_ handler: @escaping (Request) -> Answer) {
        signal(SIGPIPE, SIG_IGN)
        let listener = socket(AF_INET, sockStream, 0)
        var one: Int32 = 1
        setsockopt(listener, SOL_SOCKET, SO_REUSEADDR, &one, socklen_t(MemoryLayout<Int32>.size))
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET); addr.sin_port = 0; addr.sin_addr.s_addr = inet_addr("127.0.0.1")
        var size = socklen_t(MemoryLayout<sockaddr_in>.size)
        _ = withUnsafePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { bind(listener, $0, size) } }
        listen(listener, 64)
        _ = withUnsafeMutablePointer(to: &addr) { $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { getsockname(listener, $0, &size) } }
        fd = listener
        port = Int(UInt16(bigEndian: addr.sin_port))
        Thread.detachNewThread { [weak self] in
            while true {
                let c = accept(listener, nil, nil)
                if c < 0 { break }
                Thread.detachNewThread {
                    defer { close(c) }
                    guard let request = TestNode.read(c) else { return }
                    guard let node = self else { return }
                    node.lock.lock(); node.seen.append(request); node.lock.unlock()
                    TestNode.write(c, handler(request))
                }
            }
        }
    }
    func stop() { shutdown(fd, Int32(SHUT_RDWR)); close(fd) }

    private static func read(_ c: Int32) -> Request? {
        var data: [UInt8] = []
        var chunk = [UInt8](repeating: 0, count: 65536)
        var headEnd: Int? = nil, length = 0
        while true {
            if headEnd == nil, data.count >= 4 {
                for i in 0...(data.count - 4) where data[i] == 13 && data[i + 1] == 10 && data[i + 2] == 13 && data[i + 3] == 10 { headEnd = i + 4; break }
                if let h = headEnd {
                    for line in String(decoding: data[..<h], as: UTF8.self).components(separatedBy: "\r\n") where line.lowercased().hasPrefix("content-length:") {
                        length = Int(line.dropFirst(15).trimmingCharacters(in: .whitespaces)) ?? 0
                    }
                }
            }
            if let h = headEnd, data.count >= h + length { break }
            let n = recv(c, &chunk, chunk.count, 0)
            if n <= 0 { return nil }
            data += chunk[..<n]
        }
        let head = String(decoding: data[..<headEnd!], as: UTF8.self).components(separatedBy: "\r\n")[0].split(separator: " ")
        guard head.count >= 2 else { return nil }
        var headers: [String: String] = [:]
        for line in String(decoding: data[..<headEnd!], as: UTF8.self).components(separatedBy: "\r\n").dropFirst() {
            let kv = line.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            if kv.count == 2 { headers[kv[0].lowercased()] = kv[1].trimmingCharacters(in: .whitespaces) }
        }
        return Request(method: String(head[0]), path: String(head[1]), body: Array(data[headEnd!..<(headEnd! + length)]), headers: headers)
    }

    private static func write(_ c: Int32, _ a: Answer) {
        let head = "HTTP/1.1 \(a.status) Answer\r\nContent-Type: application/json\r\nContent-Length: \(a.length ?? a.body.count)\r\n\(a.location.map { "Location: \($0)\r\n" } ?? "")\(a.encoding.map { "Content-Encoding: \($0)\r\nVary: Accept-Encoding\r\n" } ?? "")Connection: close\r\n\r\n"
        let bytes = a.raw.map { Array($0.utf8) } ?? Array(head.utf8) + a.body
        var done = 0
        while done < bytes.count {
            let n = bytes[done...].withUnsafeBytes { send(c, $0.baseAddress, $0.count, 0) }
            if n <= 0 { return }   // the reader hung up
            done += n
        }
    }
}
