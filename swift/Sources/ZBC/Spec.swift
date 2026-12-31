// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation

/// One command-line parameter of a transaction description (spec/transactions/README.md).
public struct ParamDef: Decodable {
    public let name: String, kind: String, required: Bool, help: String
    public let `default`: String?, min: Int64?, max: Int64?
    /// A comma-separated list of values of `kind`.
    public var list: Bool? = nil
    /// The variable of the environment that holds the value when its place is `@env` or empty (a private key that is not the sender's).
    public var env: String? = nil
    /// The bounds of a text's length in UTF-8 bytes. With `min_bytes` an empty text is no way to ask for the default: it is refused.
    public var min_bytes: Int? = nil, max_bytes: Int? = nil
    /// 0 is refused; only a ZooBC account is taken.
    public var not_zero: Bool? = nil, zbc_only: Bool? = nil
    public init(name: String, kind: String, required: Bool, help: String, default: String? = nil, min: Int64? = nil, max: Int64? = nil, list: Bool? = nil, env: String? = nil,
                min_bytes: Int? = nil, max_bytes: Int? = nil, not_zero: Bool? = nil, zbc_only: Bool? = nil) {
        self.name = name; self.kind = kind; self.required = required; self.help = help; self.default = `default`; self.min = min; self.max = max; self.list = list; self.env = env
        self.min_bytes = min_bytes; self.max_bytes = max_bytes; self.not_zero = not_zero; self.zbc_only = zbc_only
    }
    /// What an empty text in this parameter's place says: its default, when it has one and no `min_bytes` (cli-contract.md 1).
    public func orDefault(_ value: String) -> String {
        guard value.isEmpty, min_bytes == nil, let d = `default` else { return value }
        return d
    }
}

public struct FieldDef: Decodable {
    public let name: String, encoding: String, from: String
    public let size: Int?, value: String?, when: String?, computed: String?, default_from: String?, when_zero: String?
}

/// One transaction command of spec/transactions. `recipient`: none, required, or from:<parameter>; `options`: the options the
/// command takes (any other is refused); `rules`: the rules whose form in force the command builds.
public struct TxDef: Decodable {
    public let name: String, type: UInt32, command: String, description: String, sender_key: String, recipient: String
    public let options: [String], needs_node: Bool, custom: String?, params: [ParamDef], body: [FieldDef]
    public let example: [String: String], rules: [String]
}

/// One command of spec/helpers.json: it sends no transaction.
public struct HelperDef: Decodable {
    public let command: String, description: String, params: [ParamDef], options: [String], section: String
}

public enum Spec {
    public static let commands: [TxDef] = try! JSONDecoder().decode([TxDef].self, from: Data(commandsJSON.utf8))
    public static let byName: [String: TxDef] = Dictionary(uniqueKeysWithValues: commands.map { ($0.command, $0) })
    public static func command(_ name: String) -> TxDef? { byName[name] }
    public static let helpers: [HelperDef] = try! JSONDecoder().decode([HelperDef].self, from: Data(helpersJSON.utf8))
    public static let helperByName: [String: HelperDef] = Dictionary(uniqueKeysWithValues: helpers.map { ($0.command, $0) })
    public static func helper(_ name: String) -> HelperDef? { helperByName[name] }
}
