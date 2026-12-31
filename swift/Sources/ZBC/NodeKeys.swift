// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation

/// A node's public key with its type: `typed` is type byte || key. ML-DSA-44 keys are data here.
public struct NodeKey: Equatable {
    public static let ed25519: UInt8 = 1, mlDsa44: UInt8 = 2
    public let typed: [UInt8]
    public let type: UInt8
    /// `ed25519` or `ml-dsa-44`.
    public let typeName: String

    /// Throws on an unknown type or a length that is not the type's.
    public init(typed: [UInt8]) throws {
        guard let t = typed.first else { throw Address.Invalid(message: "empty node key") }
        let length: Int
        switch t {
        case NodeKey.ed25519: typeName = "ed25519"; length = 32
        case NodeKey.mlDsa44: typeName = "ml-dsa-44"; length = 1312
        default: throw Address.Invalid(message: "unknown node key type \(t)")
        }
        guard typed.count == 1 + length else { throw Address.Invalid(message: "a node key of type \(typeName) has \(length) bytes, got \(typed.count - 1)") }
        type = t; self.typed = typed
    }
    /// The key without its type byte.
    public var key: [UInt8] { Array(typed.dropFirst()) }
    /// SHA3-256("ZBC-NODE-KEY-V1" || typed key): what names the node on the chain.
    public var hash: [UInt8] { SHA3.hash256(Array("ZBC-NODE-KEY-V1".utf8), typed) }
    /// The node's ZNK_ text, over the key hash.
    public var name: String { Address.encode(hash, prefix: "ZNK")! }
    /// The node's own account: type 17 || key hash (36 bytes). It sends duties and receives nothing.
    public var accountBytes: [UInt8] { Address.typed(AccountType.node, hash) }
    public var id: Int64 { LE.readI64(hash, 0) & Int64.max }
}

/// A proof line read (spec/node-keys.md 8): the node's typed key and the proof of ownership it made. Nothing secret.
public struct NodeProof: Equatable {
    /// What begins a proof line.
    public static let word = "ZBCNODE1:"
    /// How many blocks a proof of ownership stays good after the block it names.
    public static let lifeBlocks: UInt64 = 720
    public let key: NodeKey
    public let message: [UInt8]
    /// Typed: its type byte first.
    public let signature: [UInt8]
    public let blockHeight: UInt32
    /// What a body carries: message || typed signature.
    public var proof: [UInt8] { message + signature }
    /// Whether `check` verifies the signature: an Ed25519 one. An ML-DSA-44 one is for the C++ tools and the chain.
    public var verifiedHere: Bool { key.type == NodeKey.ed25519 }

    /// Whether a text is meant as a proof line, well written or not.
    public static func isText(_ text: String) -> Bool { text.withoutBlanksAround.hasPrefix(word) }

    /// The proof line of a typed key and its proof of ownership (message || typed signature).
    public static func write(_ key: NodeKey, proof: [UInt8]) -> String {
        let b = key.typed + proof
        return word + Data(b + SHA3.hash256(b).prefix(4)).base64EncodedString()
    }

    /// Reads a proof line. The signature inside is not checked here: `check` does that.
    public init(line: String) throws {
        let damaged = Address.Invalid(message: "the node's proof is damaged: copy the whole line again")
        let text = line.withoutBlanksAround
        guard text.hasPrefix(NodeProof.word) else { throw Address.Invalid(message: "this is not a node's proof: it begins with \(NodeProof.word)") }
        let body = String(text.dropFirst(NodeProof.word.count))
        // strict: the standard alphabet only, a length that is a multiple of four, no bits left over in the last character
        guard body.utf8.count % 4 == 0, body.utf8.allSatisfy({ ($0 >= 65 && $0 <= 90) || ($0 >= 97 && $0 <= 122) || ($0 >= 48 && $0 <= 57) || $0 == 43 || $0 == 47 || $0 == 61 }),
              let data = Data(base64Encoded: body), data.base64EncodedString() == body, data.count >= 5 else { throw damaged }
        let all = Array(data), b = Array(all.dropLast(4))
        guard Array(SHA3.hash256(b).prefix(4)) == Array(all.suffix(4)) else { throw damaged }
        let keySize: Int, sigSize: Int
        switch b[0] {
        case NodeKey.ed25519: keySize = 33; sigSize = 65
        case NodeKey.mlDsa44: keySize = 1313; sigSize = 2421
        default: throw Address.Invalid(message: "the node's proof names a key type this program does not know")
        }
        guard b.count > keySize + sigSize else { throw Address.Invalid(message: "the node's proof is too short for its key type") }
        key = try NodeKey(typed: Array(b[..<keySize]))
        message = Array(b[keySize..<(b.count - sigSize)]); signature = Array(b.suffix(sigSize))
        var h: UInt32 = 0
        if message.count >= 4 { for i in 0..<4 { h |= UInt32(message[message.count - 4 + i]) << UInt32(8 * i) } }
        blockHeight = h
    }

    /// Refuse a proof that is not good for `account`, the typed account that signs the transaction. Usage error: made for
    /// another account, or too old for a chain at `tipHeight` (nil = not asked). Exit 10: the signature is not the key's.
    /// An ML-DSA-44 signature is not verified here (this package does not hold that algorithm: `verifiedHere` is false): the caller
    /// says so, and the chain judges it.
    public func check(account: [UInt8], tipHeight: UInt32? = nil) throws {
        guard message.count == account.count + 36, Array(message.prefix(account.count)) == account else {
            throw ToolError.usage("this proof was made for another account than the one that signs here: make it again on the node for this account")
        }
        var good = signature[0] == key.type
        if good && key.type == NodeKey.ed25519 { good = Ed25519.verify(Array(NodeKeys.ownerDomain.utf8) + [0] + message, Array(signature.dropFirst()), key.key) }
        guard good else { throw ToolError(ExitCode.verifyFailed, "the proof's signature is not the node key's: make it again on the node") }
        if let tip = tipHeight, UInt64(tip) + 1 > UInt64(blockHeight) + NodeProof.lifeBlocks {
            throw ToolError.usage("this proof names block \(blockHeight) and the chain is at \(tip): it is too old (\(NodeProof.lifeBlocks) blocks at most); make it again on the node")
        }
    }
}

/// What stands in a node's place on the command line: its key (`pair`), its proof line (`proof`) or its name alone.
public struct NodeArg {
    public let hash: [UInt8], name: String, key: NodeKey?, pair: KeyPair?, proof: NodeProof?
}

/// Typed node keys: the layout of a chain that has them (spec/node-keys.md). A chain with bare node keys
/// names a node by its Ed25519 public key; everything outside this file keeps that layout. ML-DSA-44 keys are data here:
/// their type, length, hash, name and account, and the bodies built from a typed key and a proof made elsewhere. This
/// package does not sign with them.
public enum NodeKeys {
    public static let ownerDomain = "ZBC-NODE-OWNER-V1", dutyDomain = "ZBC-DUTY-V1"
    /// The commands a node's own account may send.
    public static let dutyCommands = ["fee-vote-commit", "fee-vote-reveal", "governance-vote", "queue-attendance", "attest-event"]
    /// Those of them an ordinary account may not send on a chain with typed node keys.
    public static let nodeOnlyCommands = Array(dutyCommands.prefix(4))
    /// The one a node's own account pays a fee for (a queued node's comes from its stake).
    public static let paidByTheNode = ["queue-attendance"]
    /// The commands that take the node's key as `node_privkey` and name the node in their body.
    public static let nodeKeyCommands = ["register-node", "update-node", "remove-node", "claim-node"]

    /// What the output of a key change says.
    public static let keyChangeNote = "The change takes effect node_key_change_delay_blocks after its block (GET /api/v1/blockchain/fee-params); until then the node "
        + "works with its old key. The replaced key can never be used again."

    /// Reads `ed25519:<64 hex>`, a proof line, or (where nothing has to be proven) a `ZNK_` name. No error repeats the text.
    public static func nodeArg(_ text: String, nameWillDo: Bool = false) throws -> NodeArg {
        if NodeProof.isText(text) {
            let proof = try NodeProof(line: text)
            return NodeArg(hash: proof.key.hash, name: proof.key.name, key: proof.key, pair: nil, proof: proof)
        }
        if Address.isNodeName(text) {
            guard nameWillDo else { throw Address.Invalid(message: "a node's name proves nothing: give the node's proof line or its key") }
            guard let hash = try? Address.parseKey32(text), hash.count == 32 else { throw Address.Invalid(message: "not a valid ZNK_ name") }
            return NodeArg(hash: hash, name: Address.encode(hash, prefix: "ZNK")!, key: nil, pair: nil, proof: nil)
        }
        let pair = try keyPair(text), key = pair.nodeKey!
        return NodeArg(hash: key.hash, name: key.name, key: key, pair: pair, proof: nil)
    }

    /// Whether a node argument asks for the layout with typed node keys: a typed key or a proof line.
    public static func isTypedText(_ text: String) -> Bool { isKeyText(text) || NodeProof.isText(text) }

    /// Whether the parameters of a registration command ask for the layout with typed node keys (spec/node-keys.md 7).
    public static func typedLayout(_ command: String, _ params: [String: String]) -> Bool {
        guard nodeKeyCommands.contains(command) else { return false }
        let node = params["node_privkey"] ?? ""
        return isTypedText(node) || Address.isNodeName(node) || (command == "update-node" && !(params["new_node_privkey"] ?? "").isEmpty)
    }

    /// Whether a proof of ownership is made here, from the latest block. A proof line names its own block.
    public static func needsReferenceBlock(_ def: TxDef, _ params: [String: String]) -> Bool {
        guard def.needs_node, typedLayout(def.command, params) else { return def.needs_node }
        if def.command == "claim-node" { return true }   // the proof of ownership is made at the latest block
        let new = def.command == "update-node" ? params["new_node_privkey"] ?? "" : ""
        return !NodeProof.isText(new.isEmpty ? params["node_privkey"] ?? "" : new)
    }

    private static func readArg(_ field: String, _ text: String, nameWillDo: Bool) throws -> NodeArg {
        do { return try nodeArg(text, nameWillDo: nameWillDo) } catch let e as Address.Invalid { throw ToolError.usage("\(field): \(e.message)") }
    }
    /// The node a registration command names and, in a key change, its new key.
    private static func nodeArgs(_ command: String, _ params: [String: String]) throws -> (NodeArg, NodeArg?) {
        let new = command == "update-node" ? params["new_node_privkey"] ?? "" : ""
        let node = try readArg("node_privkey", params["node_privkey"] ?? "", nameWillDo: command == "remove-node" || !new.isEmpty)
        if new.isEmpty { return (node, nil) }
        let next = try readArg("new_node_privkey", new, nameWillDo: false)
        if next.hash == node.hash { throw ToolError.usage("new_node_privkey is the node's present key: nothing to change") }
        return (node, next)
    }

    /// Before anything is asked of a node: refuse node arguments that cannot be right, and a proof line that is not this sender's.
    public static func checkNodeArgs(_ def: TxDef, _ params: [String: String], sender: KeyPair) throws {
        guard typedLayout(def.command, params) else { return }
        let (node, next) = try nodeArgs(def.command, params)
        if def.command != "remove-node", let proof = (next ?? node).proof { try proof.check(account: sender.accountBytes) }
    }

    /// A typed Ed25519 signature: 01 || Ed25519(seed, domain || 00 || message).
    public static func sign(domain: String, _ message: [UInt8], _ key: KeyPair) -> [UInt8] {
        var signed = Array(domain.utf8)
        signed.append(0); signed += message
        return [NodeKey.ed25519] + key.sign(signed)
    }

    /// Whether a key text is meant as a typed node key, well written or not: it begins with a type word and a colon.
    public static func isKeyText(_ text: String) -> Bool {
        let t = text.lowercased()
        return t.hasPrefix("ed25519:") || t.hasPrefix("ml-dsa-44:")
    }

    /// Reads `ed25519:<64 hex>`: the node on a chain with typed node keys; as the sender of a transaction it is the node's own account.
    /// The text is a secret: no error repeats it.
    public static func keyPair(_ text: String) throws -> KeyPair {
        if text.hasPrefix("ml-dsa-44:") { throw Address.Invalid(message: "ML-DSA-44 node keys are data only here: this tool does not sign with them") }
        let secret = String(text.dropFirst(8))
        guard text.hasPrefix("ed25519:"), Enc.isHex(secret, 64), let seed = Enc.unhex(secret) else { throw Address.Invalid(message: "a node's key must be written ed25519:<64 hex characters>") }
        guard seed.contains(where: { $0 != 0 }) else { throw Address.Invalid(message: "a node's key cannot be zero") }
        return try KeyPair(seed: seed, typedNode: true)
    }

    /// What a node's key signs, under ZBC-NODE-OWNER-V1, to be owned by an account.
    public static func ownershipMessage(ownerAccount: [UInt8], _ block: Custom.ReferenceBlock) -> [UInt8] { ownerAccount + block.hash + LE.u32(block.height) }
    public static func proofOfOwnership(ownerAccount: [UInt8], node: KeyPair, _ block: Custom.ReferenceBlock) -> [UInt8] {
        let msg = ownershipMessage(ownerAccount: ownerAccount, block)
        return msg + sign(domain: ownerDomain, msg, node)
    }

    private static func hash32(_ h: [UInt8]) throws -> [UInt8] {
        guard h.count == 32 else { throw Address.Invalid(message: "a node key hash must be 32 bytes") }
        return h
    }
    public static func registerBody(_ node: NodeKey, ownerAccount: [UInt8], lockedBalance: Int64, proof: [UInt8]) -> [UInt8] {
        var out = node.typed
        out += ownerAccount; out += LE.i64(lockedBalance); out += proof
        return out
    }
    /// `newKey` changes the node's key; the proof is then the new key's.
    public static func updateBody(currentKeyHash: [UInt8], lockedBalance: Int64, proof: [UInt8], newKey: NodeKey? = nil) throws -> [UInt8] {
        var out = try hash32(currentKeyHash)
        out += LE.i64(lockedBalance); out += newKey?.typed ?? [0]; out += proof
        return out
    }
    public static func removeBody(keyHash: [UInt8]) throws -> [UInt8] { try hash32(keyHash) }
    public static func claimBody(keyHash: [UInt8], proof: [UInt8]) throws -> [UInt8] { try hash32(keyHash) + proof }

    /// Which node keys a chain has (spec/node-keys.md 6): true = typed, false = bare, nil = not known. `info` is the node/info
    /// reply, `feeParams` the fee-params reply (nil = not read). No version number decides.
    public static func typedNodeKeys(_ info: JSON?, feeParams: JSON? = nil) -> Bool? {
        if let t = info?["node_key_type"]?.string, !t.isEmpty { return true }   // a text; true, 5 or a list decides nothing
        guard let reply = feeParams, reply.isObject else { return nil }
        return reply.has("node_key_change_delay_blocks")   // there with a null value too
    }

    /// Whether a command signs for a node or names it in its body, so that it has to learn which node keys the chain has.
    public static func isNodeCommand(_ command: String) -> Bool { nodeKeyCommands.contains(command) || dutyCommands.contains(command) }

    /// Refuse (usage error) parameters that cannot be right for a chain whose layout is known (spec/node-keys.md 7).
    public static func checkLayout(_ def: TxDef, _ params: [String: String], typed: Bool?) throws {
        guard let typed = typed else { return }
        if !typed {
            if def.params.contains(where: { $0.kind == "privkey" && $0.list != true && isTypedText(params[$0.name] ?? "") }) {
                throw ToolError.usage("this chain has bare node keys: give the node's key as 64 hex characters, without a type word")
            }
            if def.command == "update-node" && !(params["new_node_privkey"] ?? "").isEmpty { throw ToolError.usage("this chain has bare node keys: a node's key cannot be changed there") }
            return
        }
        let node = params["node_privkey"] ?? ""
        if (nodeKeyCommands.contains(def.command) && !(isTypedText(node) || Address.isNodeName(node))) || (nodeOnlyCommands.contains(def.command) && !isKeyText(params[def.sender_key] ?? "")) {
            throw ToolError.usage("this chain has typed node keys: give the node's key as ed25519:<64 hex characters>")
        }
    }

    /// message || typed signature: made here with the node's key at the latest block, or the one of its proof line, checked.
    private static func ownershipProof(_ a: NodeArg, _ input: Custom.Input) throws -> [UInt8] {
        if let p = a.proof { try p.check(account: input.sender.accountBytes, tipHeight: input.block?.height); return p.proof }
        guard let block = input.block else { throw ToolError.internalError("proof of ownership needs the latest block") }
        return proofOfOwnership(ownerAccount: input.sender.accountBytes, node: a.pair!, block)
    }

    /// Fill the fields of the registration bodies on a chain with typed node keys (spec/node-keys.md 4, 8 and 9); returns extra output fields.
    static func computeFields(_ input: Custom.Input, _ ctx: Body.Context) throws -> [(String, Any)] {
        let command = input.def.command
        let (node, next) = try nodeArgs(command, input.params)
        ctx.computed["node_public_key"] = command == "register-node" ? node.key!.typed : node.hash
        var extra: [(String, Any)] = [("node_znk", node.name)]
        if let key = node.key { extra.append(("node_key_type", key.typeName)); extra.append(("node_key_hash", Enc.hex(node.hash))) }
        if command == "remove-node" { return extra }
        extra.append(("owner_zbc", input.sender.address))
        if let next = next {   // a key change: the new key proves itself, the present one is only named
            ctx.computed["proof_of_ownership"] = next.key!.typed + (try ownershipProof(next, input))
            extra += [("new_node_znk", next.name), ("new_node_key_type", next.key!.typeName), ("new_node_key_hash", Enc.hex(next.hash)), ("key_change", keyChangeNote)]
            if let p = next.proof { extra.append(("proof_verified", p.verifiedHere)) }
            return extra
        }
        let proof = try ownershipProof(node, input)
        // an update says before the proof whether it changes the key: 00 = it does not
        ctx.computed["proof_of_ownership"] = command == "update-node" ? [0] + proof : proof
        if let p = node.proof { extra.append(("proof_verified", p.verifiedHere)) }
        return extra
    }
}
