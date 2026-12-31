// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation
#if canImport(FoundationNetworking)
import FoundationNetworking
#endif

/// A node's URL as every tool reads it (spec/cli-contract.md 2).
public enum NodeURL {
    private static let noMachineHead = "the node URL is refused: it is nothing but "
    /// The refusal of a host that is nothing but `n` hex characters: it names no machine, and it is not repeated.
    public static func noMachine(_ n: Int) -> String {
        noMachineHead + "\(n) hex characters, which names no machine. They are not repeated: they may be a key given in the wrong place. Nothing was asked of it"
    }

    private static func isHex(_ u: Unicode.Scalar) -> Bool { Typed.isHexScalar(u) }
    private static func text(_ s: ArraySlice<Unicode.Scalar>) -> String { var v = String.UnicodeScalarView(); v.append(contentsOf: s); return String(v) }

    /// (the URL that is asked, "") or ("", why it is refused, in the C++ tools' words). http or https, and http when the text has no
    /// scheme; a host; a port from 1 to 65535 in digits, else the scheme's; a path, kept as the API's prefix. Refused: another scheme
    /// (a URL library would open a file for file://), no host, '@', '?', '#', a backslash, a space or a control character, a port that
    /// is no number, an IPv6 address without its closing bracket, and a host that is nothing but 48 or more hex characters (a key in
    /// the place of the address: it is never looked up, and the refusal does not repeat it). The tests stand in this order.
    public static func read(_ url: String) -> (asked: String, refused: String) {
        func refused(_ why: String) -> (String, String) { ("", "the node URL \(url) \(why)") }
        let u = Array(url.unicodeScalars)
        var scheme = "http", rest = u[...]
        if text(u.prefix(8)).lowercased() == "https://" { scheme = "https"; rest = u[8...] }
        else if text(u.prefix(7)).lowercased() == "http://" { rest = u[7...] }
        else if url.contains("://") { return refused("is neither http:// nor https://") }
        let slash = rest.firstIndex(of: "/") ?? rest.endIndex
        let authority = rest[rest.startIndex..<slash], path = rest[slash...]
        if isNoText(url) { return refused("is refused: it holds U+FFFD, which stands in the place of bytes that are no UTF-8") }
        func bad(_ c: Unicode.Scalar) -> Bool { c.value < 0x21 || c.value == 0x7f || c == "\\" }
        if authority.contains(where: { bad($0) || $0 == "@" || $0 == "?" || $0 == "#" }) {
            return refused("is refused: its host part holds '@', '?', '#', a backslash, a space or a control character")
        }
        if path.contains(where: { bad($0) || $0 == "?" || $0 == "#" }) {
            return refused("is refused: its path holds '?', '#', a backslash, a space or a control character")
        }
        var port: ArraySlice<Unicode.Scalar>? = nil
        let host: ArraySlice<Unicode.Scalar>, named: String
        if authority.first == "[" {
            let inside = authority.dropFirst()
            guard let close = inside.firstIndex(of: "]") else { return refused("opens an IPv6 address with '[' and does not close it") }
            host = inside[inside.startIndex..<close]
            let after = inside[(close + 1)...]
            if let first = after.first {
                if first != ":" { return refused("has something after its IPv6 address that is not a port") }
                port = after.dropFirst()
            }
            if !host.allSatisfy({ isHex($0) || $0 == ":" || $0 == "." }) { return refused("has a malformed IPv6 address") }
            named = "[" + text(host).lowercased() + "]"
        } else {
            if let colon = authority.firstIndex(of: ":") {
                host = authority[authority.startIndex..<colon]
                port = authority[(colon + 1)...]
                if port!.contains(":") { return refused("has more than one ':' (an IPv6 address goes in brackets)") }
            } else { host = authority }
            named = text(host).lowercased()
        }
        if host.isEmpty { return refused("names no host") }
        var digits = host
        if host.count >= 2, host[host.startIndex] == "0", host[host.startIndex + 1] == "x" || host[host.startIndex + 1] == "X" { digits = host.dropFirst(2) }
        if digits.count >= Typed.hexRun, digits.allSatisfy(isHex) { return ("", noMachine(host.count)) }
        var portText = ""
        if let p = port {
            guard p.count >= 1, p.count <= 5, p.allSatisfy({ $0.value >= 48 && $0.value <= 57 }), let n = Int(text(p)), n >= 1, n <= 65535 else {
                return refused("has a port that is not a number from 1 to 65535")
            }
            portText = ":\(n)"
        }
        var prefix = path
        while prefix.last == "/" { prefix = prefix.dropLast() }
        return ("\(scheme)://\(named)\(portText)\(text(prefix))", "")
    }

    /// The URL holds the character that stands for bytes that are no UTF-8 (a ZBC_API that is none): it is not what anybody wrote.
    public static func isNoText(_ url: String) -> Bool { url.unicodeScalars.contains("\u{FFFD}") }

    /// The URL is refused because its host is nothing but hex characters: so also when nothing would be asked of it (--offline).
    public static func mayBeAKey(_ url: String) -> Bool { read(url).refused.hasPrefix(noMachineHead) }
}

/// The node/gateway HTTP client (spec/api.md): node info, submit, status, transaction, account, latest block. No redirect is
/// followed, whatever the method; an answer is read up to 4 MiB; an answer cut short of the length it names is no answer; a body
/// with NaN, Infinity or bytes that are no UTF-8 is no JSON.
public final class Client {
    /// An answer of a node is read up to 4 MiB; a longer one is no answer of a node.
    public static let answerLimit = 4 * 1024 * 1024

    /// The address as it was given: the words of an error name it so.
    public let givenApi: String
    /// The URL that is asked.
    public let api: String
    /// Why the address is refused ("" = it is not): no request is ever made then.
    public let refused: String
    /// Bound for each wait on the node (to connect, to send, for the next part of its answer), not for the whole call.
    public let timeoutSeconds: Double
    /// The header Location of the last answer: where a redirect points, which is reported and never followed.
    public private(set) var location = ""

    public init(api: String = "http://localhost:8080", timeoutSeconds: Double = 20) {
        givenApi = api
        (self.api, refused) = NodeURL.read(api)
        self.timeoutSeconds = timeoutSeconds
    }

    /// One HTTP answer: the status, the body as text, and its JSON (nil when the body is none).
    public struct Reply {
        public let status: Int, text: String, json: JSON?
        /// The JSON, or the text.
        public var body: Any { json.map { $0 as Any } ?? text }
    }

    private func failed(_ path: String, _ why: String, outcome: String? = nil, named: String? = nil) -> ToolError {
        ToolError(ExitCode.nodeUnreachable, "Connection failed: \(path) on \(named ?? api): \(why)", extra: outcome.map { [("outcome", $0)] } ?? [])
    }

    func call(_ method: String, _ path: String, body: [UInt8]? = nil) throws -> Reply {
        if !refused.isEmpty { throw ToolError(ExitCode.usage, "--api: " + refused, extra: [("outcome", "not_sent")]) }
        guard let url = URL(string: api + path), url.host != nil else { throw failed(path, "no address", outcome: "not_sent", named: givenApi) }   // a host that is no host
        var headers = [("Accept", "application/json"), ("User-Agent", "zbc-cli/1.0"),
                       // The bytes as the node wrote them: a compressed answer's Content-Length counts the compressed bytes, and what is read
                       // here is what the library made of them, so a whole answer would look cut short.
                       ("Accept-Encoding", "identity")]
        if body != nil { headers.append(("Content-Type", "application/json")) }
        #if canImport(FoundationNetworking)
        let got = Curl.shared?.ask(method, url, headers, body, seconds: timeoutSeconds) ?? Taker.ask(method, url, headers, body, seconds: timeoutSeconds)
        #else
        let got = Taker.ask(method, url, headers, body, seconds: timeoutSeconds)
        #endif
        location = got.location
        if got.tooLong {   // whether a node took what was sent is not known
            let route = path.split(separator: "?", maxSplits: 1, omittingEmptySubsequences: false).first.map(String.init) ?? path
            throw ToolError(ExitCode.nodeUnreachable, "the answer of \(givenApi) to \(route) is longer than 4 MiB (\(Client.answerLimit) bytes) and was not read to its end: that is no answer of a ZooBC node", kind: .answerTooLong)
        }
        switch got.failure {
        case .timedOut: throw ToolError(ExitCode.timeout, "Timed out: \(path) on \(api)")
        // it never connected: nothing was sent; anything else broke after connecting, and what the node took is not known
        case .neverConnected(let why): throw failed(path, why, outcome: "not_sent")
        case .broke(let why): throw failed(path, why)
        case nil: break
        }
        if !["", "chunked"].contains(got.transfer) { throw failed(path, "an answer in the transfer coding \(got.transfer) cannot be read") }
        guard got.status != 0 else { throw failed(path, "no answer") }
        // the length the header names is owed, unless the status says there is no body. An answer that came compressed though
        // none was asked for names the length of other bytes than these: the library that unpacked it says when it was cut.
        if let owed = got.length, !got.encoded, got.status != 204, got.status != 304, method != "HEAD", Int64(got.data.count) < owed {
            throw failed(path, "the answer ended \(owed - Int64(got.data.count)) bytes before the length it names")
        }
        // JSON is UTF-8 and has no NaN and no Infinity (api.md): a body with either is read as a body that is no JSON, all of it
        let text = String(decoding: got.data, as: UTF8.self)
        return Reply(status: got.status, text: text, json: JSON.parse(Array(got.data)))
    }

    /// GET a route: (HTTP status, the JSON or nil). `quiet`: no answer at all is status 0 instead of an error.
    public func getJson(_ path: String, quiet: Bool = false) throws -> (status: Int, json: JSON?) {
        do { let r = try call("GET", path); return (r.status, r.json) }
        catch let e as ToolError { if quiet { return (0, nil) }; throw e }
    }

    /// GET a route whose answer is a JSON object; any other answer is an error with the contract's exit code.
    public func getOrThrow(_ path: String) throws -> JSON {
        let r = try call("GET", path)
        guard r.status == 200, let j = r.json, j.isObject else {
            let why = r.json.flatMap { $0.isObject ? $0["error"] : nil }.map { JSONText.dumps($0) } ?? String(String.UnicodeScalarView(r.text.unicodeScalars.prefix(200)))
            throw ToolError(r.status >= 500 ? ExitCode.nodeBusy : r.status == 404 ? ExitCode.notFound : ExitCode.rejected, "the node answered HTTP \(r.status): \(why)", extra: [("http_code", r.status)])
        }
        return j
    }

    /// DELETE /api/v1/transactions/pending/<hash> (spec/commands.md 12.6): (HTTP status, the JSON or the text).
    public func cancelPending(_ txHash: String, signature: [UInt8], timestamp: Int64) throws -> Reply {
        try call("DELETE", "/api/v1/transactions/pending/" + txHash, body: Array(JSONText.dumps([("signature", Enc.hex(signature)), ("timestamp", timestamp)] as [(String, Any)]).utf8))
    }

    /// GET /api/v1/node/info: the JSON as the node gave it (nil when it is none).
    public func nodeInfo() throws -> JSON? {
        let r = try call("GET", "/api/v1/node/info")
        guard r.status == 200 else {
            throw ToolError(r.status >= 500 ? ExitCode.nodeBusy : ExitCode.nodeUnreachable,
                            "cannot read /api/v1/node/info from \(givenApi) (HTTP \(r.status)) to learn which chain to sign for; pass --genesis <hex> to sign for a known chain", extra: [("http_code", r.status)])
        }
        return r.json
    }

    /// GET /api/v1/blockchain/fee-params: which node keys the chain has (NodeKeys.typedNodeKeys); nil when it cannot be read.
    public func feeParams() -> JSON? {
        guard let r = try? call("GET", "/api/v1/blockchain/fee-params"), r.status == 200, let j = r.json, j.isObject else { return nil }
        return j
    }

    /// GET /api/v1/blockchain/estimate-fee: the least fee of a transaction of these sizes (spec/api.md 3c); nil when it cannot be
    /// read. A price is a whole number from 0 up that fits 64 bits: -1, "5", 1e30, 5.5, true are no answer, never a low price.
    public func estimateFee(_ query: [(String, String)]) -> UInt64? {
        let q = query.map { "\($0.0)=\($0.1)" }.joined(separator: "&")
        guard let r = try? call("GET", "/api/v1/blockchain/estimate-fee?" + q), r.status == 200, let j = r.json, j.isObject else { return nil }
        return j["minimum_fee"]?.uint64
    }

    /// The chain to sign for, as the node names it (spec/api.md 1): `signing_version`, a JSON integer of 2 or more that fits 64 bits
    /// (read at its full width, never cut to 32 bits), and a genesis hash of 64 hex characters. Any other answer names no chain:
    /// an error of kind `noChainNamed`, exit 3. Never the legacy digest: a signature over it is valid on no chain of today, and an
    /// answer without signing_version 2 is not a node of one (`--genesis v1` asks for it by name).
    public func signingRule() throws -> SigningContext { try Client.signingRule(of: try nodeInfo(), api: givenApi) }

    /// The same, of a node/info answer already read.
    public static func signingRule(of info: JSON?, api: String) throws -> SigningContext {
        guard let i = info, i.isObject, let version = i["signing_version"]?.uint64, version >= 2, let g = i["genesis_hash"]?.string, Enc.isHex(g, 64) else {
            throw ToolError(ExitCode.nodeUnreachable, "the API at \(api) does not name a chain to sign for (no signing_version 2 and genesis hash in /api/v1/node/info); pass --genesis <hex> to sign for a known chain", kind: .noChainNamed)
        }
        return SigningContext(version: 2, genesisHash: Enc.unhex(g)!, typedNodeKeys: NodeKeys.typedNodeKeys(i))
    }

    /// POST /api/v1/transactions -> the answer; `judgePost` says what it means. Transport failures throw.
    public func submit(_ payload: [(String, Any)]) throws -> Reply {
        try call("POST", "/api/v1/transactions", body: Array(JSONText.dumps(payload).utf8))
    }

    /// The node's answer to an accepted transaction. Give its hash (hex): an answer that does not name it is no acceptance.
    public func submitOrThrow(_ payload: [(String, Any)], txHash: String = "") throws -> Reply {
        let r = try submit(payload)
        let j = Client.judgePost(r.status, r, txHash: txHash, api: givenApi, location: location)
        if j.outcome != "accepted" { throw ToolError(j.code, j.words, extra: [("http_code", r.status), ("api_response", r.body), ("outcome", j.outcome)]) }
        return r
    }

    /// The upper-case code of a gateway's own refusal, made before it forwards anything; "" for anything else.
    private static func gatewayCode(_ answer: JSON?) -> String {
        guard let a = answer, a.isObject, !a.has("success"), !a.has("code"), let code = a["error"]?.string else { return "" }
        let u = Array(code.unicodeScalars)
        guard let first = u.first, first.value >= 65, first.value <= 90, u.count <= 64,
              u.allSatisfy({ ($0.value >= 65 && $0.value <= 90) || ($0.value >= 48 && $0.value <= 57) || $0 == "_" }) else { return "" }
        return code
    }

    /// What the answer to a submission says (spec/api.md 2a): (outcome, exit code, words). Outcome: accepted, refused (a node's own
    /// words: the same transaction will not be taken), not_sent (no node received it from this request) or unknown. `txHash`: the
    /// transaction's hash, which an acceptance names; `api` the address the submission went to and `location` the header of a
    /// redirect, for the words.
    public static func judgePost(_ status: Int, _ reply: Reply, txHash: String = "", api: String = "", location: String = "") -> (outcome: String, code: Int, words: String) {
        let answer = reply.json
        let said = (answer?.isObject == true ? answer?["error"]?.string : nil) ?? ""
        let code = gatewayCode(answer)
        if status >= 200 && status < 300 {
            if txHash.isEmpty || (answer?.isObject == true && (answer?["transaction_hash"]?.text ?? "").lowercased() == txHash) { return ("accepted", 0, "") }
            return ("unknown", ExitCode.rejected, "the API answered HTTP \(status) without naming this transaction (no matching transaction_hash): it may not be a ZooBC node")
        }
        let text = !said.isEmpty ? said : (answer.map { JSONText.dumps($0) } ?? reply.text)
        if status >= 300 && status < 400 {
            return ("not_sent", ExitCode.nodeUnreachable, "the API at \(api) answered a redirect (HTTP \(status) to \(location.isEmpty ? "no Location" : location)) and took nothing; give the address it names as --api")
        }
        if status >= 500 { return (status == 503 && !said.isEmpty && code.isEmpty ? "not_sent" : "unknown", ExitCode.nodeBusy, text) }
        if status == 429 { return ("not_sent", ExitCode.nodeBusy, text) }
        if !code.isEmpty {
            return ("not_sent", ExitCode.nodeUnreachable, "the gateway did not forward it (HTTP \(status) \(code): \(answer?["message"]?.text ?? "")): no node received it from this request")
        }
        if !said.isEmpty { return ("refused", ExitCode.classifyNodeError(status, said), said) }
        let head = String(String.UnicodeScalarView(text.unicodeScalars.prefix(200)))
        return ("unknown", ExitCode.nodeUnreachable, "the API answered HTTP \(status) in no node's words (\(head)): whether a node received it is unknown")
    }

    private func refusal(_ r: Reply, notFound: String? = nil) -> ToolError {
        if r.status == 404, let words = notFound { return ToolError(ExitCode.notFound, words, extra: [("http_code", r.status), ("api_response", r.body)]) }
        return ToolError(ExitCode.classifyNodeError(r.status, r.text), r.text, extra: [("http_code", r.status), ("api_response", r.body)])
    }

    /// GET /api/v1/transactions/<hash>/status; a 404 answers status not_found rather than throwing.
    public func status(_ hash: String) throws -> [(String, Any)] {
        let r = try call("GET", "/api/v1/transactions/\(hash)/status")
        guard r.status == 200 || r.status == 404 else { throw refusal(r) }
        var out: [(String, Any)] = [("transaction_hash", hash), ("status", r.status == 404 ? "not_found" : "unknown")]
        for m in r.json?.members ?? [] { if let i = out.firstIndex(where: { $0.0 == m.key }) { out[i].1 = m.value } else { out.append((m.key, m.value)) } }
        out.removeAll { $0.0 == "http_code" }; out.append(("http_code", r.status))
        return out
    }

    /// GET /api/v1/transactions/<hash>; exit 7 when unknown.
    public func transaction(_ hash: String) throws -> JSON? {
        let r = try call("GET", "/api/v1/transactions/\(hash)")
        guard r.status == 200 else { throw refusal(r, notFound: "Transaction not found") }
        return r.json
    }

    /// GET /api/v1/accounts/<address>; exit 7 when unknown.
    public func account(_ address: String) throws -> JSON? {
        let safe = CharacterSet(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_.-~")
        let r = try call("GET", "/api/v1/accounts/\(address.addingPercentEncoding(withAllowedCharacters: safe) ?? address)")
        guard r.status == 200 else { throw refusal(r, notFound: "Account not found") }
        return r.json
    }

    /// GET /api/v1/nodes: the node registry, each node with its node_public_key (the key hash on a chain with typed node keys) and
    /// owner account_address (hex).
    public func nodes() throws -> JSON {
        let r = try call("GET", "/api/v1/nodes")
        guard r.status == 200 else { throw ToolError(ExitCode.internalError, "Failed to fetch the registered node owner from \(api)", extra: [("http_code", r.status)]) }
        guard let j = r.json else { throw ToolError(ExitCode.internalError, "Cannot read the registered node owner: the reply is not JSON") }
        return j
    }

    /// GET /api/v1/blocks/latest: the reference block for a proof of ownership (`block_hash`, or a gateway's `hash`). Both are
    /// signed: a text of 64 hex and a whole number of 32 bits, or it is no answer. Never cut, and never read as 0.
    public func latestBlock() throws -> Custom.ReferenceBlock {
        let r = try call("GET", "/api/v1/blocks/latest")
        let named = r.json?["block_hash"].flatMap { $0.isSet ? $0 : nil } ?? r.json?["hash"]
        guard r.status == 200, let h = named?.string, Enc.isHex(h, 64), let hash = Enc.unhex(h), let n = r.json?["height"]?.int64, let height = UInt32(exactly: n) else {
            throw ToolError(ExitCode.internalError, "Failed to fetch latest block from \(api)", extra: [("http_code", r.status)])
        }
        return Custom.ReferenceBlock(hash: hash, height: height)
    }
}

/// What came for one request.
struct Got {
    enum Failure { case timedOut, neverConnected(String), broke(String) }
    var data = Data(), status = 0, location = "", tooLong = false
    var length: Int64? = nil      // the bytes the header owes
    var encoded = false           // it came compressed though none was asked for
    var transfer = ""             // the header Transfer-Encoding, in small letters
    var failure: Failure? = nil

    /// The head of the answer: its status and what `value` gives for a header's name.
    mutating func take(status s: Int, _ value: (String) -> String?) {
        func small(_ name: String) -> String { (value(name) ?? "").trimmingCharacters(in: .whitespaces).lowercased() }
        status = s
        location = value("Location") ?? ""
        encoded = !["", "identity"].contains(small("Content-Encoding"))
        transfer = small("Transfer-Encoding")
        #if !canImport(FoundationNetworking)
        if transfer == "identity" { transfer = "chunked" }   // Apple's URLSession has put the chunks together, and calls the coding so
        #endif
        // a chunked answer is as long as its chunks say; a length that 64 bits do not hold is owed all the same, and no answer is that long
        let named = transfer == "chunked" ? "" : small("Content-Length")
        length = !named.isEmpty && named.utf8.allSatisfy { (48...57).contains($0) } ? Int64(named) ?? Int64.max : nil
    }
    /// A piece of the body; false: more than an answer may have, stop.
    mutating func add(_ chunk: Data) -> Bool {
        data.append(chunk)
        if data.count > Client.answerLimit { tooLong = true }
        return !tooLong
    }
}

/// One request through URLSession.
final class Taker: NSObject, URLSessionDataDelegate, @unchecked Sendable {
    private let done = DispatchSemaphore(value: 0), lock = NSLock()
    private var got = Got(), finished = false
    private static let noHttp = "an answer that is no HTTP"

    static func ask(_ method: String, _ url: URL, _ headers: [(String, String)], _ body: [UInt8]?, seconds: Double) -> Got {
        var req = URLRequest(url: url)
        req.httpMethod = method
        for (name, value) in headers { req.setValue(value, forHTTPHeaderField: name) }
        if let b = body { req.httpBody = Data(b) }
        let cfg = URLSessionConfiguration.ephemeral
        cfg.timeoutIntervalForRequest = seconds
        cfg.timeoutIntervalForResource = 7 * 86400
        cfg.requestCachePolicy = .reloadIgnoringLocalCacheData
        cfg.httpShouldSetCookies = false
        cfg.httpCookieAcceptPolicy = .never
        cfg.urlCache = nil
        let taker = Taker()
        let session = URLSession(configuration: cfg, delegate: taker, delegateQueue: nil)
        defer { session.invalidateAndCancel() }
        session.dataTask(with: req).resume()
        taker.done.wait()
        return taker.locked { taker.got }
    }
    private func locked<T>(_ what: () -> T) -> T { lock.lock(); defer { lock.unlock() }; return what() }
    private func take(_ response: URLResponse?) {
        guard let h = response as? HTTPURLResponse else { return }
        #if !canImport(FoundationNetworking)
        // Apple's URLSession takes bytes that are no HTTP/1 for the body of an answer 200 without a header; every answer of a node has one
        if h.allHeaderFields.isEmpty { locked { got.failure = .broke(Taker.noHttp) }; return }
        #endif
        locked { got.take(status: h.statusCode) { h.value(forHTTPHeaderField: $0) } }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
                    completionHandler: @escaping (URLRequest?) -> Void) {
        take(response)
        completionHandler(nil)   // a redirect is an answer, not a place to go
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive response: URLResponse, completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
        take(response)
        completionHandler(.allow)
    }
    func urlSession(_ session: URLSession, dataTask: URLSessionDataTask, didReceive chunk: Data) {
        if !locked({ got.tooLong || got.add(chunk) }) { dataTask.cancel() }
    }
    func urlSession(_ session: URLSession, task: URLSessionTask, didCompleteWithError error: Error?) {
        if locked({ got.status == 0 }) { take(task.response) }
        let first: Bool = locked {
            if let e = error as NSError? {
                // not NSURLErrorUnsupportedURL: on Linux it is also said of an answer that is no HTTP/1, after the whole request
                let never = [NSURLErrorCannotConnectToHost, NSURLErrorCannotFindHost, NSURLErrorDNSLookupFailed, NSURLErrorSecureConnectionFailed, NSURLErrorServerCertificateUntrusted,
                             NSURLErrorServerCertificateHasBadDate, NSURLErrorServerCertificateHasUnknownRoot, NSURLErrorServerCertificateNotYetValid, NSURLErrorClientCertificateRejected,
                             NSURLErrorBadURL].contains(e.code)
                got.failure = e.code == NSURLErrorTimedOut ? .timedOut : never ? .neverConnected(e.localizedDescription) : .broke(e.localizedDescription)
            }
            #if !canImport(FoundationNetworking)
            if got.failure == nil && got.data.starts(with: Array("HTTP/".utf8)) { got.failure = .broke(Taker.noHttp) }   // the same, of a head it could not read
            #endif
            defer { finished = true }
            return !finished
        }
        if first { done.signal() }
    }
}
