// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

// zbc-cli: every ZooBC transaction as a subcommand, plus sign-message and verify-message.
import Foundation
import ZBC

let io = Cli.Io(
    stdin: { Enc.text(Array(FileHandle.standardInput.readDataToEndOfFile())) },
    stdout: { FileHandle.standardOutput.write(Data($0.utf8)) },
    stderr: { FileHandle.standardError.write(Data($0.utf8)) },
    // a variable that is set and is no UTF-8 is not one that is not set: it is given with U+FFFD in it, which no key, no genesis hash and
    // no URL may hold
    env: { getenv($0).map { String(cString: $0) } },
    isTty: isatty(0) != 0,
    // a person at a terminal: one line; nothing of a secret is shown
    prompt: { text, secret in
        if secret {
            guard let typed = Terminal.secret(text) else {
                FileHandle.standardError.write(Data("this terminal cannot hide what is typed: nothing was read\n".utf8))
                return ""
            }
            return Enc.text(typed)
        }
        FileHandle.standardOutput.write(Data(text.utf8))
        return Enc.text(Terminal.line())
    })
// the arguments as the system gave them: CommandLine.arguments puts other characters in the place of bytes that are no UTF-8
let arguments = (1..<max(1, Int(CommandLine.argc))).compactMap { CommandLine.unsafeArgv[$0] }.map { word in Array(UnsafeBufferPointer(start: word, count: strlen(word))).map { UInt8(bitPattern: $0) } }
exit(Int32(Cli.run(bytes: arguments, io)))
