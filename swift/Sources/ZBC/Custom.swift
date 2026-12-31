// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation

/// The hand-written parts the descriptions mark computed or custom (spec/transactions/README.md).
public enum Custom {
    /// The block a proof of ownership refers to.
    public struct ReferenceBlock { public let hash: [UInt8]; public let height: UInt32; public init(hash: [UInt8], height: UInt32) { self.hash = hash; self.height = height } }

    public struct Input {
        public let def: TxDef, params: [String: String], sender: KeyPair, ctx: SigningContext, timestamp: Int64, block: ReferenceBlock?
        public init(def: TxDef, params: [String: String], sender: KeyPair, ctx: SigningContext, timestamp: Int64, block: ReferenceBlock? = nil) {
            self.def = def; self.params = params; self.sender = sender; self.ctx = ctx; self.timestamp = timestamp; self.block = block
        }
    }

    /// owner (36) || block hash (32) || height u32le, then the NODE key's signature over those bytes: the node
    /// consents to being owned by that account, and the chain verifies with the node's public key (signing.md 6,
    /// rule poown_required). Until 2026-10-19 this signed with the owner key.
    public static func proofOfOwnership(_ owner: KeyPair, node: KeyPair, _ block: ReferenceBlock) -> [UInt8] {
        var msg = owner.accountBytes
        msg += block.hash; msg += LE.u32(block.height)
        return msg + node.sign(msg)
    }

    /// How long another account's claim on a node waits for the owner when the node does not say (node rule claim_notifies_owner).
    public static let nodeClaimDelayBlocks: Int64 = 40320

    private static func grouped(_ n: Int64) -> String {
        var out = "", digits = Array(String(n))
        while digits.count > 3 { out = "," + String(digits.suffix(3)) + out; digits.removeLast(3) }
        return String(digits) + out
    }

    /// (recipient, message) of a claim-node transaction: the node's registered owner and the notice it is sent. `registry` is
    /// the reply of GET /api/v1/nodes, `claimer` the claiming account (36 typed bytes), `delayBlocks` the chain's wait
    /// (node_claim_delay_blocks of GET /api/v1/blockchain/fee-params; 40320 when the node does not say). The recipient is the owner
    /// account the registry lists for the node key. When the claimer is someone else, the message is "Claim on your node <node key
    /// hex>. It executes D blocks after the block that carries this claim, unless you remove the node with your owner key." with D
    /// written 40,320; the owner's own claim carries none. Throws ToolError (internal) when the node key is not in the registry, has
    /// no owner, or the reply cannot be read. On a chain with typed node keys pass the node's key hash as `nodePublicKey`.
    public static func claimNotice(_ registry: JSON?, nodePublicKey: [UInt8], claimer: [UInt8], delayBlocks: Int64 = nodeClaimDelayBlocks) throws -> (recipient: [UInt8], message: String) {
        guard let reply = registry, reply.isObject else { throw ToolError.internalError("Cannot read the registered node owner: the reply is not a JSON object") }
        var nodes: [JSON] = []
        if let n = reply["nodes"], n.isSet {
            guard let list = n.array else { throw ToolError.internalError("Cannot read the registered node owner: nodes is not a list") }
            nodes = list
        }
        let wanted = Enc.hex(nodePublicKey)
        for node in nodes {
            guard node.isObject else { throw ToolError.internalError("Cannot read the registered node owner: a node is not a JSON object") }
            guard (node["node_public_key"]?.string ?? "") == wanted else { continue }
            var owner = ""
            if let a = node["account_address"] {
                guard let text = a.string else { throw ToolError.internalError("Cannot read the registered node owner: account_address is not hex") }
                owner = text
            }
            guard Enc.isHex(owner), let recipient = Enc.unhex(owner) else { throw ToolError.internalError("Cannot read the registered node owner: account_address is not hex") }
            if recipient == claimer { return (recipient, "") }
            if recipient.isEmpty { throw ToolError.internalError("The registered node has no owner account") }
            return (recipient, "Claim on your node \(wanted). It executes \(grouped(delayBlocks)) blocks after the block that carries this claim, unless you remove the node with your owner key.")
        }
        throw ToolError.internalError("The node key is not in the node's registry")
    }

    /// The commands whose body ends with the registered key's proof (rule registry_key_proof_of_possession): what the key
    /// is, and the tag it signs under.
    public static let registryKeyProof: [String: (what: String, tag: String)] = [
        "register-gateway": ("gateway", "ZBC-REGISTER-GATEWAY"), "register-relay": ("relay", "ZBC-REGISTER-RELAY")]

    /// What the registered key signs in a RegisterGateway or RegisterRelay: tag || genesis hash || sender account || the
    /// body before the proof.
    public static func registryKeyProofMessage(tag: String, genesisHash: [UInt8], senderAccount: [UInt8], body: [UInt8]) -> [UInt8] {
        Array(tag.utf8) + genesisHash + senderAccount + body
    }

    /// The 64 bytes a RegisterGateway or RegisterRelay body ends with: signed here by the registered key, or given and checked.
    private static func keyProof(_ input: Input, _ ctx: Body.Context, what: String, tag: String) throws -> [UInt8] {
        let p = input.params, keyText = p["\(what)_privkey"] ?? "", given = p["key_proof"] ?? ""
        guard keyText.isEmpty != given.isEmpty else {
            throw ToolError.usage("the \(what) key signs its registration (rule registry_key_proof_of_possession): give \(what)_privkey or the key_proof it made, one of the two")
        }
        guard input.ctx.genesisHash.count == 32 else {
            throw ToolError.usage("the \(what) key's proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1")
        }
        var before: [UInt8] = []
        for f in input.def.body where f.name != "key_proof" { before += try Body.encodeField(f, p, ctx) }
        let message = registryKeyProofMessage(tag: tag, genesisHash: input.ctx.genesisHash, senderAccount: input.sender.accountBytes, body: before)
        let registered = Array(before.prefix(32))
        if !keyText.isEmpty {
            guard Enc.isHex(keyText, 64), let kp = try? KeyPair(hex: keyText) else { throw ToolError.usage("\(what)_privkey must be 64 hex characters (a 32-byte private key)") }
            guard kp.publicKey == registered else { throw ToolError.usage("\(what)_privkey is not the private key of the \(what) key named; nothing was signed") }
            return kp.sign(message)
        }
        guard Enc.isHex(given, 128), let proof = Enc.unhex(given) else { throw ToolError.usage("key_proof must be the 64-byte proof as 128 hex characters") }
        guard Ed25519.verify(message, proof, registered) else {
            throw ToolError(ExitCode.verifyFailed, "the key proof was not made by the \(what) key for this registration (this sender, this chain, this key, domain and url); nothing was signed")
        }
        return proof
    }

    public static let smithingPeriod: Int64 = 15            // seconds a block
    public static let storedPieceSize: Int64 = 1 << 20      // rule stored_file_size_bound: every piece of a stored file is 1 MiB, the last may be shorter
    public static let storeFileMaxPieces = 100000
    public static let storeFileMaxAllow = 16

    /// What the upload route returns for a file: SHA3-256(piece_size u32le || total_size u64le || the piece ids).
    public static func storedFileManifestRoot(pieceSize: UInt32, totalSize: Int64, pieceIds: [UInt8]) -> [UInt8] {
        SHA3.hash256(LE.u32(pieceSize), LE.i64(totalSize), pieceIds)
    }
    /// The root a StoreFile body carries (rule stored_file_owner_root): the manifest root bound to its owner and its access block.
    public static func storedFileOwnerRoot(manifestRoot: [UInt8], owner: [UInt8], access: [UInt8]) -> [UInt8] {
        SHA3.hash256(Array("ZBC-STORED-FILE".utf8), manifestRoot, [UInt8(owner.count)], owner, access)
    }

    private static func storeFile(_ p: [String: String], _ sender: KeyPair, _ ctx: Body.Context) throws -> [(String, Any)] {
        let pieces = Enc.unhex(p["piece_ids"] ?? "") ?? []
        guard !pieces.isEmpty, pieces.count % 32 == 0 else { throw ToolError.usage("piece_ids must be a nonzero multiple of 32 bytes") }
        let count = pieces.count / 32
        let pieceSize = try Body.parseInteger(p["piece_size"] ?? "", kind: "uint32", name: "piece_size")
        let total = try Body.parseInteger(p["total_size"] ?? "", kind: "int64", name: "total_size")
        if pieceSize != storedPieceSize { throw ToolError.usage("piece_size must be \(storedPieceSize) (1 MiB): the chain refuses another piece size (rule stored_file_size_bound)") }
        if count > storeFileMaxPieces { throw ToolError.usage("too many pieces: at most \(storeFileMaxPieces)") }
        let least = Int64(count - 1) * storedPieceSize, most = Int64(count) * storedPieceSize
        guard least < total && total <= most else {
            throw ToolError.usage("total_size does not fit \(count) pieces of 1 MiB: it must be above \(least) and at most \(most) bytes (rule stored_file_size_bound)")
        }
        let isPrivate = p["--private"] != nil, allowText = p["--allow"]
        var access: [UInt8] = [], allow: [String] = []
        if isPrivate || allowText != nil {
            allow = Body.splitList(allowText ?? "")
            if allowText != nil && allow.isEmpty { throw ToolError.usage("--allow needs at least one account") }
            if allow.count > storeFileMaxAllow { throw ToolError.usage("--allow takes at most \(storeFileMaxAllow) accounts") }
            access = [(isPrivate ? 1 : 0) | (allow.isEmpty ? 0 : 2)]
            if !allow.isEmpty {
                access.append(UInt8(allow.count))
                for a in allow {
                    let b: [UInt8]
                    do { b = try Address.parseAccount(a).bytes } catch let e as Address.Invalid { throw ToolError.usage("--allow: \(e.message)") }
                    access.append(UInt8(b.count)); access += b
                }
            }
        }
        let manifest = storedFileManifestRoot(pieceSize: UInt32(pieceSize), totalSize: total, pieceIds: pieces)
        let given = p["file_root"] ?? ""
        if given != "auto" && given != "AUTO" {
            guard Enc.isHex(given, 64) else { throw ToolError.usage("file_root must be 'auto' or the manifest root as 64 hex characters") }
            guard Enc.unhex(given)! == manifest else { throw ToolError.usage("file_root is not the manifest root of these pieces (\(Enc.hex(manifest))): nothing was signed") }
        }
        let root = storedFileOwnerRoot(manifestRoot: manifest, owner: sender.accountBytes, access: access)
        ctx.computed["file_root"] = root; ctx.computed["piece_count"] = LE.u32(UInt32(count)); ctx.computed["access"] = access
        var extra: [(String, Any)] = [("file_root", Enc.hex(root)), ("manifest_root", Enc.hex(manifest)), ("root_form", "owner-bound (rule stored_file_owner_root)"), ("piece_count", count)]
        if isPrivate { extra.append(("access", "private")) }
        if !allow.isEmpty { extra.append(("allow", allow as [Any])) }
        return extra
    }

    /// Fill `ctx.computed` for the fields the generic serialiser cannot produce; returns extra output fields. `input.ctx` is the
    /// chain signed for: the key proof of register-gateway and register-relay binds its genesis hash.
    public static func computeFields(_ input: Input, _ ctx: Body.Context) throws -> [(String, Any)] {
        let p = input.params
        if NodeKeys.typedLayout(input.def.command, p) { return try NodeKeys.computeFields(input, ctx) }
        if let k = registryKeyProof[input.def.command] {
            let proof = try keyProof(input, ctx, what: k.what, tag: k.tag)
            ctx.computed["key_proof"] = proof
            return [("key_proof", Enc.hex(proof))]
        }
        var extra: [(String, Any)] = []
        switch input.def.command {
        case "store-file": return try storeFile(p, input.sender, ctx)
        case "escrow-request":
            var expiry = UInt64(bitPattern: try Body.parseInteger((p["expiry"] ?? "").isEmpty ? "0" : p["expiry"]!, kind: "uint64", name: "expiry"))
            if expiry == 0 {   // a number of blocks, from the real clock: the request closes at its own block's height + expiry
                let left = max(0, try Body.parseInteger(p["timeout"] ?? "", kind: "int64", name: "timeout") - Int64(Date().timeIntervalSince1970))
                expiry = UInt64(max(1, (left + smithingPeriod - 1) / smithingPeriod))
            }
            ctx.computed["expiry"] = LE.i64(Int64(bitPattern: expiry))
            return [("expiry_blocks", expiry)]
        case "register-node", "update-node", "claim-node":
            guard let block = input.block else { throw ToolError.internalError("proof of ownership needs the latest block") }
            guard Enc.isHex(p["node_privkey"] ?? "", 64), let node = try? KeyPair(hex: p["node_privkey"] ?? "") else { throw ToolError.usage("node_privkey must be 64 hex characters (32 bytes)") }
            ctx.computed["proof_of_ownership"] = proofOfOwnership(input.sender, node: node, block)
            extra.append(("node_znk", node.nodeAddress))
            extra.append(("owner_zbc", input.sender.address))
        case "fee-vote-reveal" where input.sender.typedNode:
            ctx.computed["voter_signature"] = []   // a chain with typed node keys: the envelope's signature is the voter's
        case "fee-vote-reveal":
            var info = Enc.unhex(p["recent_block_hash"] ?? "") ?? []
            info += LE.u32(UInt32(try Body.parseInteger(p["recent_block_height"] ?? "", kind: "uint32", name: "recent_block_height")))
            info += LE.i64(try Body.parseInteger(p["fee_vote"] ?? "", kind: "int64", name: "fee_vote"))
            let sig = input.sender.sign(info)
            ctx.computed["voter_signature"] = LE.u32(UInt32(sig.count)) + sig
        case "gateway-heartbeat":
            guard Enc.isHex(p["gateway_privkey"] ?? "", 64), let gw = try? KeyPair(hex: p["gateway_privkey"] ?? "") else { throw ToolError.usage("gateway_privkey is not a valid key") }
            let h = try Body.parseInteger(p["reference_height"] ?? "", kind: "uint32", name: "reference_height")
            guard let hash = Enc.unhex(p["reference_block_hash"] ?? ""), hash.count == 32 else { throw ToolError.usage("reference_block_hash must be 32 bytes (64 hex)") }
            var hb = gw.publicKey
            hb += LE.u32(UInt32(h)); hb += hash
            ctx.computed["signature"] = gw.sign(hb)
            extra.append(("gateway_key", Enc.hex(gw.publicKey))); extra.append(("reference_height", h)); extra.append(("reference_block_hash", p["reference_block_hash"] ?? ""))
        default: break
        }
        return extra
    }

    /// What a participant of a multisig signs (rule multisig_participant_tag): bound to the chain and to the multisig account.
    public static func multisigParticipantDigest(genesisHash: [UInt8], multisigAddress: [UInt8], inner: [UInt8]) -> [UInt8] {
        SHA3.hash256(Array("ZBC-MSIG".utf8), genesisHash, multisigAddress, inner)
    }

    /// SHA3-256(min u32le || nonce u64le || count u32le || sorted participant addresses).
    public static func multisigAddress(_ participants: [[UInt8]], nonce: Int64, minSignatures: UInt32) -> [UInt8] {
        let sorted = participants.sorted { $0.lexicographicallyPrecedes($1) }
        return SHA3.hash256(LE.u32(minSignatures) + LE.i64(nonce) + LE.u32(UInt32(sorted.count)) + sorted.flatMap { $0 })
    }

    /// The two fully custom bodies: multisig and app-settle.
    public static func body(_ input: Input) throws -> ([UInt8], [(String, Any)]) {
        switch input.def.command {
        case "multisig": return try multisig(input)
        case "app-settle": return try settle(input)
        default: throw ToolError.internalError("no custom body for \(input.def.command)")
        }
    }

    private static func multisig(_ input: Input) throws -> ([UInt8], [(String, Any)]) {
        let p = input.params
        guard input.ctx.genesisHash.count == 32 else {
            throw ToolError.usage("a multisig participant signature is bound to one chain (rule multisig_participant_tag): name the chain (--genesis <hex>, or a node), not v1")
        }
        var participants: [[UInt8]] = []
        for a in Body.splitList(p["participants"] ?? "") {
            do { participants.append(try Address.parseAccount(a).bytes) }
            catch let e as Address.Invalid { throw ToolError.usage(e.node ? e.message : "Invalid participant address: \(Typed.shown(a)): \(e.message)") }
        }
        guard !participants.isEmpty else { throw ToolError.usage("Need at least one participant") }
        let minSigs = UInt32(try Body.parseInteger(p["min_signatures"] ?? "", kind: "uint32", name: "min_signatures"))
        let nonce = try Body.parseInteger((p["nonce"] ?? "").isEmpty ? "0" : p["nonce"]!, kind: "int64", name: "nonce")
        let signers = Body.splitList(p["signer_privkeys"] ?? "")
        guard !signers.isEmpty else { throw ToolError.usage("Need at least one signer key") }
        let recipient: ParsedAddress
        do { recipient = try Address.parseAccount(p["recipient"] ?? "", role: "recipient") }
        catch let e as Address.Invalid { throw ToolError.usage(e.node ? e.message : "Invalid recipient: \(e.message)") }
        let amount = try Body.parseInteger(p["amount"] ?? "", kind: "int64", name: "amount")
        let innerFee = try Body.parseInteger((p["inner_fee"] ?? "").isEmpty ? "10000000" : p["inner_fee"]!, kind: "int64", name: "inner_fee")
        let ms = multisigAddress(participants, nonce: nonce, minSignatures: minSigs)
        let inner = try Transaction.unsignedBytes(type: Transaction.sendZBC, timestamp: input.timestamp, sender: Address.typed(AccountType.zoobc, ms), recipient: recipient.bytes, fee: innerFee, body: Transaction.sendZBCBody(amount))
        let innerHash = SHA3.hash256(inner)
        let innerDigest = multisigParticipantDigest(genesisHash: input.ctx.genesisHash, multisigAddress: ms, inner: inner)
        var sigs: [(String, [UInt8])] = []
        for sk in signers { guard Enc.isHex(sk, 64), let kp = try? KeyPair(hex: sk) else { throw ToolError.usage("Invalid signer key") }; sigs.append((Enc.hex(kp.accountBytes), kp.sign(innerDigest))) }
        sigs.sort { $0.0 < $1.0 }   // the node keeps them in a map ordered by address hex
        var body: [UInt8] = LE.u32(1)
        body += LE.u32(minSigs); body += LE.i64(nonce); body += LE.u32(UInt32(participants.count))
        for a in participants { body += a }
        body += LE.u32(UInt32(inner.count)); body += inner; body += LE.u32(1); body += innerHash; body += LE.u32(UInt32(sigs.count))
        for (addr, sig) in sigs { body += Enc.unhex(addr)!; body += LE.u32(UInt32(sig.count)); body += sig }
        let extra: [(String, Any)] = [("multisig_address", Enc.hex(ms)), ("multisig_zbc_address", Address.encode(ms, prefix: "ZBC")!), ("min_signatures", Int(minSigs)),
                                      ("inner_tx_hash", Enc.hex(innerHash)), ("inner_fee", innerFee), ("inner_timestamp", input.timestamp), ("digest_form", "participant"),
                                      ("participant_digest", Enc.hex(innerDigest)),
                                      ("fund_hint", "send ZBC to multisig_zbc_address before the signatures complete, else the inner tx stays in mempool")]
        return (body, extra)
    }

    private static func settle(_ input: Input) throws -> ([UInt8], [(String, Any)]) {
        let p = input.params
        let appId = try Body.parseInteger(p["app_id"] ?? "", kind: "int64", name: "app_id")
        guard Enc.isHex(p["p0_privkey"] ?? "", 64), Enc.isHex(p["p1_privkey"] ?? "", 64), let p0 = try? KeyPair(hex: p["p0_privkey"] ?? ""), let p1 = try? KeyPair(hex: p["p1_privkey"] ?? "") else { throw ToolError.usage("seat keys must be 64 hex") }
        let seats = [p0, p1]
        let turn = Int(try Body.parseInteger((p["opening_turn"] ?? "").isEmpty ? "0" : p["opening_turn"]!, kind: "uint8", name: "opening_turn"))
        guard turn == 0 || turn == 1 else { throw ToolError.usage("opening_turn must be 0 or 1") }
        let cells = try Body.splitList(p["moves"] ?? "").map { Int(try Body.parseInteger($0, kind: "uint8", name: "move")) }
        guard !cells.isEmpty else { throw ToolError.usage("no moves given") }
        var state = [UInt8](repeating: 0, count: 9)
        var entries: [UInt8] = []
        for (k, cell) in cells.enumerated() {
            let seat = (turn + k) % 2
            guard cell <= 8, state[cell] == 0 else { throw ToolError.usage("illegal move at seq \(k + 1)") }
            let move: [UInt8] = [UInt8(cell)]
            var pre: [UInt8] = LE.i64(appId)
            pre += LE.u32(UInt32(k + 1)); pre += SHA3.hash256(state); pre += move
            let digest = SHA3.hash256(pre)
            entries.append(UInt8(seat)); entries += LE.u16(move.count); entries += move; entries += seats[seat].sign(digest)
            state[cell] = UInt8(seat + 1)
        }
        var body: [UInt8] = LE.i64(appId)
        body += LE.u32(UInt32(cells.count)); body += LE.u32(UInt32(cells.count)); body += entries
        return (body, [("app_id", appId), ("opening_turn", turn), ("final_seq", cells.count)])
    }
}
