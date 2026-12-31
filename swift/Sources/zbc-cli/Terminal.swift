// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation

/// One line typed at the terminal of standard input. Of a secret nothing is shown while it is typed, and the terminal shows what is
/// typed again when the line is read and also when the run is ended there (spec/cli-contract.md 1).
enum Terminal {
    /// How the terminal was, and whether something is hidden now: plain memory, so that the signal's handler may read it.
    private static let before = UnsafeMutablePointer<termios>.allocate(capacity: 1)
    private static let endings: [Int32] = [SIGINT, SIGTERM, SIGHUP, SIGQUIT]

    /// The line without its end, as bytes; nil when the terminal cannot hide what is typed: nothing is read then.
    static func secret(_ text: String) -> [UInt8]? {
        guard tcgetattr(0, before) == 0 else { return nil }
        // The handler stands before the echo goes: a signal between the two would leave a terminal that shows nothing.
        let shown = before
        for s in endings {
            signal(s) { n in
                tcsetattr(0, TCSANOW, Terminal.before)
                _ = write(2, "\n", 1)
                signal(n, SIG_DFL)
                raise(n)
            }
        }
        defer { for s in endings { signal(s, SIG_DFL) } }
        var quiet = shown.pointee
        quiet.c_lflag &= ~tcflag_t(ECHO | ECHOE | ECHOK | ECHONL)
        guard tcsetattr(0, TCSADRAIN, &quiet) == 0 else { return nil }
        say(text)
        let got = line()
        tcsetattr(0, TCSADRAIN, shown)
        say("\n")   // the end of the line was not shown either
        return got
    }

    private static func say(_ text: String) { FileHandle.standardError.write(Data(text.utf8)) }

    /// Byte after byte: what was typed ahead for the next question stays there.
    static func line() -> [UInt8] {
        var out: [UInt8] = [], byte: UInt8 = 0
        while true {
            let n = read(0, &byte, 1)
            if n < 0 && errno == EINTR { continue }
            if n <= 0 || byte == UInt8(ascii: "\n") { return out }
            out.append(byte)
        }
    }
}
