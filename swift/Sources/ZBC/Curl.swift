// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

#if canImport(FoundationNetworking)
import Foundation
#if canImport(Glibc)
import Glibc
#elseif canImport(Musl)
import Musl
#endif

/// One request through libcurl itself, on Linux. Foundation's URLSession runs on libcurl there, and ends the program (a fatal error, no
/// error to catch) at a chunked answer with a trailer after its last chunk, which any host can send; spec/api.md 1 wants a trailer read
/// and not used. The library is the one Foundation has loaded: its functions are taken by name, and no package is needed for it. Where
/// they cannot be found (a program linked statically), `shared` is nil and URLSession is asked.
struct Curl: @unchecked Sendable {
    typealias Piece = @convention(c) (UnsafeMutablePointer<UInt8>?, Int, Int, UnsafeMutableRawPointer?) -> Int
    typealias Progress = @convention(c) (UnsafeMutableRawPointer?, Int64, Int64, Int64, Int64) -> Int32
    private let new: @convention(c) () -> OpaquePointer?
    private let run: @convention(c) (OpaquePointer) -> Int32
    private let free: @convention(c) (OpaquePointer) -> Void
    private let words: @convention(c) (Int32) -> UnsafePointer<CChar>?
    private let addLine: @convention(c) (OpaquePointer?, UnsafePointer<CChar>) -> OpaquePointer?
    private let freeLines: @convention(c) (OpaquePointer?) -> Void
    // curl_easy_setopt takes "...": on Linux a whole number or a pointer is handed over there as anywhere else
    private let setNumber: @convention(c) (OpaquePointer, Int32, Int) -> Int32
    private let setPointer: @convention(c) (OpaquePointer, Int32, UnsafeRawPointer?) -> Int32
    private let setPiece: @convention(c) (OpaquePointer, Int32, Piece) -> Int32
    private let setProgress: @convention(c) (OpaquePointer, Int32, Progress) -> Int32

    static let shared = Curl()
    private init?() {
        func f<T>(_ name: String, _ type: T.Type) -> T? { dlsym(nil, name).map { unsafeBitCast($0, to: type) } }
        guard let global = f("curl_global_init", (@convention(c) (Int) -> Int32).self), global(3) == 0,
              let new = f("curl_easy_init", (@convention(c) () -> OpaquePointer?).self), let run = f("curl_easy_perform", (@convention(c) (OpaquePointer) -> Int32).self),
              let free = f("curl_easy_cleanup", (@convention(c) (OpaquePointer) -> Void).self),
              let words = f("curl_easy_strerror", (@convention(c) (Int32) -> UnsafePointer<CChar>?).self),
              let addLine = f("curl_slist_append", (@convention(c) (OpaquePointer?, UnsafePointer<CChar>) -> OpaquePointer?).self),
              let freeLines = f("curl_slist_free_all", (@convention(c) (OpaquePointer?) -> Void).self), let set = dlsym(nil, "curl_easy_setopt") else { return nil }
        (self.new, self.run, self.free, self.words, self.addLine, self.freeLines) = (new, run, free, words, addLine, freeLines)
        setNumber = unsafeBitCast(set, to: (@convention(c) (OpaquePointer, Int32, Int) -> Int32).self)
        setPointer = unsafeBitCast(set, to: (@convention(c) (OpaquePointer, Int32, UnsafeRawPointer?) -> Int32).self)
        setPiece = unsafeBitCast(set, to: (@convention(c) (OpaquePointer, Int32, Piece) -> Int32).self)
        setProgress = unsafeBitCast(set, to: (@convention(c) (OpaquePointer, Int32, Progress) -> Int32).self)
    }

    /// What the callbacks fill.
    private final class State {
        var got = Got(), status = 0, head: [String: String] = [:], headEnded = false
        var moved: Int64 = -1, since = DispatchTime.now().uptimeNanoseconds, silent = false
        let limit: UInt64
        init(_ seconds: Double) { limit = seconds < 9e9 ? UInt64(max(0, seconds) * 1e9) : UInt64.max }

        /// One line of a head. An interim answer's head is none, and what comes after the head that counts is a trailer.
        func line(_ bytes: [UInt8]) {
            if headEnded { return }
            let text = String(decoding: bytes, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            if text.hasPrefix("HTTP/") {
                status = Int(text.split(separator: " ").dropFirst().first ?? "") ?? 0
                head = [:]
            } else if text.isEmpty {
                if !(100...199).contains(status) { headEnded = true; got.take(status: status) { head[$0.lowercased()] } }
            } else if let colon = text.firstIndex(of: ":") {
                let name = text[..<colon].lowercased(), value = text[text.index(after: colon)...].trimmingCharacters(in: .whitespaces)
                head[name] = head[name].map { $0 + ", " + value } ?? value
            }
        }
    }

    func ask(_ method: String, _ url: URL, _ headers: [(String, String)], _ body: [UInt8]?, seconds: Double) -> Got {
        let state = State(seconds)
        guard let h = new() else { state.got.failure = .neverConnected("no request can be made"); return state.got }
        var lines: OpaquePointer? = nil
        let said = UnsafeMutablePointer<CChar>.allocate(capacity: 512)   // CURL_ERROR_SIZE is 256
        said.initialize(repeating: 0, count: 512)
        defer { free(h); freeLines(lines); said.deallocate() }
        // "Expect:" with nothing after it: a long body is sent at once, without asking first whether it may
        for (name, value) in headers { lines = addLine(lines, "\(name): \(value)") ?? lines }
        lines = addLine(lines, "Expect:") ?? lines
        let me = Unmanaged.passUnretained(state).toOpaque()
        _ = url.absoluteString.withCString { setPointer(h, 10002, $0) }                    // URL
        _ = method.withCString { setPointer(h, 10036, $0) }                                // CUSTOMREQUEST
        if let b = body {
            _ = setNumber(h, 30120, b.count)                                               // POSTFIELDSIZE_LARGE
            _ = b.withUnsafeBytes { setPointer(h, 10165, $0.baseAddress ?? UnsafeRawPointer(said)) }   // COPYPOSTFIELDS
        }
        _ = setPointer(h, 10023, UnsafeRawPointer(lines))                                  // HTTPHEADER
        _ = "".withCString { setPointer(h, 10102, $0) }                                    // ACCEPT_ENCODING: unpack what comes packed unasked
        _ = setNumber(h, 52, 0)                                                            // FOLLOWLOCATION: a redirect is an answer, not a place to go
        _ = setNumber(h, 99, 1)                                                            // NOSIGNAL
        _ = setNumber(h, 75, 1)                                                            // FORBID_REUSE
        // the certificates to trust: libcurl's own, or the file named for URLSession on Linux
        if let file = ProcessInfo.processInfo.environment["URLSessionCertificateAuthorityInfoFile"], file.hasPrefix("/") { _ = file.withCString { setPointer(h, 10065, $0) } }   // CAINFO
        _ = setPointer(h, 10010, UnsafeRawPointer(said))                                   // ERRORBUFFER
        _ = setPointer(h, 10001, me)                                                       // WRITEDATA, WRITEFUNCTION
        _ = setPiece(h, 20011) { bytes, size, count, me in
            guard let me = me, let bytes = bytes else { return size * count }
            return Unmanaged<State>.fromOpaque(me).takeUnretainedValue().got.add(Data(bytes: bytes, count: size * count)) ? size * count : -1
        }
        _ = setPointer(h, 10029, me)                                                       // HEADERDATA, HEADERFUNCTION
        _ = setPiece(h, 20079) { bytes, size, count, me in
            if let me = me, let bytes = bytes { Unmanaged<State>.fromOpaque(me).takeUnretainedValue().line(Array(UnsafeBufferPointer(start: bytes, count: size * count))) }
            return size * count
        }
        // the seconds without a byte in either direction, as for URLSession; curl calls this about once a second
        _ = setNumber(h, 78, 0x7fffffff / 1000)                                            // CONNECTTIMEOUT: not curl's own 300 seconds
        _ = setNumber(h, 43, 0)                                                            // NOPROGRESS
        _ = setPointer(h, 10057, me)                                                       // XFERINFODATA, XFERINFOFUNCTION
        _ = setProgress(h, 20219) { me, _, down, _, up in
            guard let me = me else { return 0 }
            let s = Unmanaged<State>.fromOpaque(me).takeUnretainedValue(), now = DispatchTime.now().uptimeNanoseconds
            if down + up != s.moved { s.moved = down + up; s.since = now; return 0 }
            s.silent = now - s.since >= s.limit
            return s.silent ? 1 : 0
        }
        let code = withExtendedLifetime(state) { run(h) }
        if code == 0 || state.got.tooLong { return state.got }
        let why = said.pointee != 0 ? String(cString: said) : words(code).map { String(cString: $0) } ?? "error \(code)"
        // not a URL, no such proxy or host, no connection, no secure connection: nothing was sent. Not 1 (no such protocol): only http and
        // https come here, and curl says 1 as well of an answer that is no HTTP/1, which comes after the whole request
        state.got.failure = state.silent || code == 28 ? .timedOut : [3, 5, 6, 7, 35, 58, 59, 60, 66, 77, 83, 90, 91].contains(code) ? .neverConnected(why) : .broke(why)
        return state.got
    }
}
#endif
