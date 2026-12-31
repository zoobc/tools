// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci

import Foundation
import XCTest
@testable import ZBC

/// Every file in spec/vectors, through the library and in-process through the CLI.
final class VectorsTests: XCTestCase {
    func load(_ name: String) throws -> [String: Any] { try T.load(name) }
    func s(_ o: [String: Any], _ k: String) -> String { T.s(o, k) }
    func i64(_ v: Any?) -> Int64 { T.i64(v) }
    func params(_ v: [String: Any]) -> [String: String] { T.params(v) }
    func cli(_ args: [String], stdin: String = "", env: [String: String] = [:]) -> (Int, String, String) { T.cli(args, stdin: stdin, env: env) }
    func json(_ text: String) -> [String: Any] { T.json(text) }
    func canonical(_ v: Any) -> String { T.canonical(v) }

    func testKeysAndWallets() throws {
        let d = try load("keys.json")
        for x in d["seeds"] as! [[String: Any]] {
            let kp = try KeyPair(hex: s(x, "seed"))
            XCTAssertEqual(Enc.hex(kp.publicKey), s(x, "public_key")); XCTAssertEqual(kp.address, s(x, "address")); XCTAssertEqual(kp.nodeAddress, s(x, "node_address"))
        }
        for w in d["wallets"] as! [[String: Any]] {
            XCTAssertTrue(Wallet.validateMnemonic(s(w, "mnemonic")))
            for a in w["accounts"] as! [[String: Any]] {
                let (kp, path) = try Wallet.account(s(w, "mnemonic"), index: Int(i64(a["index"])), passphrase: s(w, "passphrase"))
                XCTAssertEqual(path, s(a, "path")); XCTAssertEqual(Enc.hex(kp.seed), s(a, "seed")); XCTAssertEqual(kp.address, s(a, "address")); XCTAssertEqual(kp.nodeAddress, s(a, "node_address"))
            }
        }
    }

    func testAddresses() throws {
        let vectors = try load("addresses.json")["vectors"] as! [[String: Any]]
        XCTAssertGreaterThan(vectors.count, 90)
        for v in vectors {
            let input = s(v, "input"), chain = s(v, "chain")
            if v["valid"] as? Bool == true {
                let p = try Address.parse(input, chain: chain)
                XCTAssertEqual(Int64(p.type), i64(v["account_type"]), input); XCTAssertEqual(Enc.hex(p.bytes), s(v, "address_bytes"), input)
                XCTAssertEqual(p.typeName, s(v, "type_label"), "\(input) (\(chain)): label")
                if v["account"] as? Bool == false {   // a node's name: read, and refused wherever an account is asked
                    XCTAssertThrowsError(try Address.parseAccount(input, chain: chain), input) { XCTAssertEqual(($0 as? Address.Invalid)?.node, true, input) }
                } else { XCTAssertEqual(try Address.parseAccount(input, chain: chain).bytes, p.bytes, input) }
            } else {
                XCTAssertThrowsError(try Address.parse(input, chain: chain), input) { XCTAssertTrue($0 is Address.Invalid, input) }
            }
        }
        // EIP-55 is Keccak-256, not SHA3-256: one wrong case in a mixed-case address is a wrong checksum
        XCTAssertEqual(Enc.hex(SHA3.keccak256([])), "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470")
        XCTAssertFalse(Address.eip55Fails("d8dA6BF26964aF9D7eEd9e03E53415D37aA96045"))
        XCTAssertTrue(Address.eip55Fails("D8dA6BF26964aF9D7eEd9e03E53415D37aA96045"))
        XCTAssertFalse(Address.eip55Fails("d8da6bf26964af9d7eed9e03e53415d37aa96045"))
    }

    func testMessages() throws {
        let d = try load("messages.json")
        let chain = Enc.unhex(s((d["vectors"] as! [[String: Any]])[0], "genesis_hash"))!
        for v in d["vectors"] as! [[String: Any]] {   // ZBC-MSG-v2: chain-bound
            let kp = try KeyPair(hex: s(v, "seed")); let msg = Enc.unhex(s(v, "message_hex"))!; let g = Enc.unhex(s(v, "genesis_hash"))!; let sig = Enc.unhex(s(v, "signature"))!
            let sm = Message.sign(kp, msg, genesisHash: g)
            XCTAssertEqual([sm.scheme, sm.genesisHash, sm.address, sm.publicKey, sm.digest, sm.signature], ["ZBC-MSG-v2", s(v, "genesis_hash"), s(v, "address"), s(v, "public_key"), s(v, "digest"), s(v, "signature")])
            let r = Message.check(s(v, "address"), msg, sig, genesisHash: g)
            XCTAssertTrue(r.valid); XCTAssertEqual(r.scheme, Message.scheme); XCTAssertEqual(Enc.hex(r.digest), s(v, "digest"))
            XCTAssertFalse(Message.verify(s(v, "address"), msg, sig, genesisHash: nil), "a v2 signature needs the chain it was signed for")
        }
        for v in d["legacy_v1"] as! [[String: Any]] {   // ZBC-MSG-v1: accepted until the sunset, refused after, never produced
            let msg = Enc.unhex(s(v, "message_hex"))!; let sig = Enc.unhex(s(v, "signature"))!
            XCTAssertEqual(Enc.hex(Message.digestV1(msg)), s(v, "digest"))
            let r = Message.check(s(v, "address"), msg, sig, genesisHash: chain, now: Message.v1Sunset - 1)
            XCTAssertTrue(r.valid, s(v, "message")); XCTAssertEqual(r.scheme, Message.schemeV1Accepted); XCTAssertEqual(Enc.hex(r.digest), s(v, "digest"))
            XCTAssertTrue(Message.verify(s(v, "address"), msg, sig, genesisHash: nil, now: Message.v1Sunset - 1), "v1 needs no chain")
            XCTAssertFalse(Message.verify(s(v, "address"), msg, sig, genesisHash: chain, now: Message.v1Sunset), "v1 is refused from the sunset on")
            XCTAssertFalse(Message.verify(s(v, "address"), msg, sig, genesisHash: nil, now: Message.v1Sunset))
        }
        for n in d["invalid"] as! [[String: Any]] {
            let g = Enc.isHex(s(n, "genesis_hash"), 64) ? Enc.unhex(s(n, "genesis_hash")) : nil
            XCTAssertFalse(Message.verify(s(n, "address"), Array(s(n, "message").utf8), Enc.unhex(s(n, "signature")) ?? [], genesisHash: g), s(n, "case"))
        }
    }

    func keyOf(_ text: String) throws -> KeyPair { try T.keyOf(text) }

    /// The envelope of a vector around `body`, compared with every expected field. `recipient`: what a builder made.
    func checkSigned(_ v: [String: Any], _ body: [UInt8], recipient built: [UInt8] = []) throws {
        let name = s(v, "name"); let e = v["expected"] as! [String: Any]
        let def = try XCTUnwrap(Spec.command(s(v, "command")), name)
        let kp = try keyOf(s(v, "key"))
        var recipient = built
        if def.recipient == "required" { recipient = try Address.parseAccount(params(v)["recipient"] ?? "", chain: s(v, "chain")).bytes }
        else if def.recipient.hasPrefix("from:") { recipient = try Address.parseAccount(params(v)[String(def.recipient.dropFirst(5))] ?? "").bytes }
        else { XCTAssertEqual(def.recipient, "none", "\(name): a recipient rule this suite does not know") }
        var message = v["message"] as? String ?? ""
        if let registry = v["node_registry"], !(registry is NSNull) {   // claim-node: the registered owner, and the notice when the signer is someone else
            let text = params(v)["node_privkey"]!
            let node = NodeKeys.typedLayout(s(v, "command"), params(v)) ? try NodeKeys.nodeArg(text).hash : try KeyPair(hex: text).publicKey
            let notice = try Custom.claimNotice(JSON(any: registry), nodePublicKey: node, claimer: kp.accountBytes)
            recipient = notice.recipient; message = notice.message
        }
        var escrow: Escrow? = nil
        if let em = v["escrow"] as? [String: Any] {
            XCTAssertEqual(Set(em.keys), ["approver", "commission", "timeout", "instruction"], name)
            escrow = Escrow(approver: s(em, "approver"), commission: i64(em["commission"]), timeout: i64(em["timeout"]), instruction: s(em, "instruction"))
        }
        let signed = try Transaction.sign(type: UInt32(i64(v["type"])), timestamp: i64(v["timestamp"]), sender: kp, recipient: recipient, fee: i64(v["fee"]), body: body,
                                          ctx: try SigningContext.of(s(v, "genesis")), escrow: escrow, message: Array(message.utf8))
        XCTAssertEqual(Enc.hex(signed.unsigned), s(e, "unsigned_bytes"), name); XCTAssertEqual(Enc.hex(signed.digest), s(e, "digest"), name)
        XCTAssertEqual(Enc.hex(signed.signature), s(e, "signature"), name); XCTAssertEqual(Enc.hex(signed.bytes), s(e, "transaction_bytes"), name)
        XCTAssertEqual(Enc.hex(signed.hash), s(e, "transaction_hash"), name)
        XCTAssertEqual(canonical(signed.payload), canonical(e["payload"]!), "\(name) payload")
    }

    /// What a vector may hold: a field this suite does not know fails it, so that nothing is skipped without a word.
    static let vectorFields: Set<String> = ["name", "command", "type", "key", "params", "fee", "timestamp", "genesis", "message", "escrow", "reference_block", "expected",
                                            "node_registry", "files", "options", "chain"]

    static let computedLabels: Set<String> = ["", "proof_of_ownership", "key_proof", "gateway_signature", "escrow_request", "voter_signature", "store_file"]

    func testCoreTransactions() throws {
        let vectors = try load("transactions.json")["vectors"] as! [[String: Any]]
        XCTAssertEqual(vectors.count, 15)
        for v in vectors {
            XCTAssertTrue(Set(v.keys).isSubset(of: Self.vectorFields), "\(s(v, "name")): \(Set(v.keys).subtracting(Self.vectorFields))")
            let p = params(v)
            let body: [UInt8]
            switch s(v, "command") {
            case "send-zbc": body = Transaction.sendZBCBody(Int64(p["amount"]!)!)
            case "approve-escrow": body = try Transaction.approvalEscrowBody(UInt32(p["approval"]!)!, Enc.unhex(p["transaction_hash"]!)!)
            default: XCTFail("\(s(v, "name")): a command this test does not build"); continue
            }
            XCTAssertEqual(Enc.hex(body), s(v["expected"] as! [String: Any], "body"), s(v, "name"))
            try checkSigned(v, body)
        }
    }

    /// Every vector of transactions-all.json and node-keys.json through the library: the custom commands through their builder,
    /// recipient included. An unknown command, field or `custom` label fails.
    func testAllTransactionTypes() throws {
        let vectors = (try load("transactions-all.json")["vectors"] as! [[String: Any]]) + (try load("node-keys.json")["transactions"] as! [[String: Any]])
        XCTAssertEqual(vectors.count, 103)
        var compared = 0
        for v in vectors {
            let name = s(v, "name")
            XCTAssertTrue(Set(v.keys).isSubset(of: Self.vectorFields), "\(name): \(Set(v.keys).subtracting(Self.vectorFields))")
            let def = try XCTUnwrap(Spec.command(s(v, "command")), name)
            let p = T.paramsWithOptions(v), kp = try keyOf(s(v, "key")), ctx = try SigningContext.of(s(v, "genesis"))
            var body: [UInt8], recipient: [UInt8] = []
            let label = def.custom ?? ""
            if Commands.custom.contains(label) {
                let built = try Commands.build(def, p, sender: kp, ctx: ctx, chain: s(v, "chain"), messageBytes: (v["message"] as? String ?? "").utf8.count)
                XCTAssertEqual(Int64(built.type), i64(v["type"]), name)
                body = built.body; recipient = built.recipient
            } else if label == "multisig" || label == "settle" {
                body = try Custom.body(Custom.Input(def: def, params: p, sender: kp, ctx: ctx, timestamp: i64(v["timestamp"]), block: nil)).0
            } else {
                // the labels whose fields Custom.computeFields makes; any other label is one this suite does not know
                XCTAssertTrue(Self.computedLabels.contains(label), "\(name): the label \(label) is built by nothing this test runs")
                var block: Custom.ReferenceBlock? = nil
                if let b = v["reference_block"] as? [String: Any] { block = Custom.ReferenceBlock(hash: Enc.unhex(s(b, "block_hash"))!, height: UInt32(i64(b["height"]))) }
                var files: [String: [UInt8]] = [:]
                for (k, h) in v["files"] as? [String: Any] ?? [:] { files[k] = try XCTUnwrap(Enc.unhex(h as? String ?? "?"), name) }
                let bc = Body.Context(sender: kp, files: files)
                _ = try Custom.computeFields(Custom.Input(def: def, params: p, sender: kp, ctx: ctx, timestamp: i64(v["timestamp"]), block: block), bc)
                body = try Body.build(def, params(v), bc)
            }
            XCTAssertEqual(Enc.hex(body), s(v["expected"] as! [String: Any], "body"), "\(name) body")
            compared += 1
            if name == "claim-node/other-claimer" {
                // kept as committed (bare node keys, which the tools no longer build): its notice has the wording of the tools
                // before 0.7.2, so its body is compared and its envelope is not. node-keys.json has the claim with the notice of today.
                continue
            }
            try checkSigned(v, body, recipient: recipient)
        }
        XCTAssertEqual(compared, 103)
    }

    func testEveryCommandHasAVector() throws {
        var have = Set<String>()
        for v in (try load("transactions-all.json")["vectors"] as! [[String: Any]]) + (try load("node-keys.json")["transactions"] as! [[String: Any]]) { have.insert(s(v, "command")) }
        for c in try load("commands.json")["vectors"] as! [[String: Any]] where i64((c["expected"] as! [String: Any])["exit_code"]) == 0 { have.insert((c["args"] as! [String])[0]) }
        have.insert("voucher-create")   // its keys are random: check-commands-cli.py
        XCTAssertEqual(Spec.commands.map { $0.command }.filter { !have.contains($0) }, [])
        XCTAssertEqual(Spec.helpers.map { $0.command }.filter { !have.contains($0) }, [])
        XCTAssertEqual(Spec.commands.count, 86); XCTAssertEqual(Spec.helpers.count, 10); XCTAssertEqual(Cli.messageCommands.count, 3)
        // `zbc-cli list` names every one of them, and no name of before 0.7.2
        let (rc, out, _) = cli(["list"])
        XCTAssertEqual(rc, 0)
        XCTAssertTrue(out.hasPrefix("ZooBC unified transaction CLI — 99 commands."), String(out.prefix(60)))
        let listed = Set(out.split(separator: "\n").filter { $0.hasPrefix("  ") }.compactMap { $0.split(separator: " ").first.map(String.init) })
        for name in Spec.commands.map({ $0.command }) + Spec.helpers.map({ $0.command }) + Cli.messageCommands.map({ $0.0 }) { XCTAssertTrue(listed.contains(name), name) }
    }

    func testNodeKeys() throws {
        let d = try load("node-keys.json"), c = d["context"] as! [String: Any]
        func hex(_ o: [String: Any], _ k: String) -> [UInt8] { Enc.unhex(s(o, k))! }
        let owner = hex(c, "owner_account"), locked = i64(c["locked_balance"]), block = Custom.ReferenceBlock(hash: hex(c, "block_hash"), height: UInt32(i64(c["block_height"])))
        XCTAssertEqual(Enc.hex(NodeKeys.ownershipMessage(ownerAccount: owner, block)), s(c, "proof_message"))
        let keys = d["keys"] as! [[String: Any]]
        for k in keys {
            let key = try NodeKey(typed: hex(k, "typed_key"))
            XCTAssertEqual(Int64(key.type), i64(k["type"])); XCTAssertEqual(key.name, s(k, "name")); XCTAssertEqual(key.id, i64(k["node_id"]))
            XCTAssertEqual(Enc.hex(key.key), s(k, "key")); XCTAssertEqual(Enc.hex(key.typed), s(k, "typed_key"))
            XCTAssertEqual(Enc.hex(key.hash), s(k, "key_hash")); XCTAssertEqual(Enc.hex(key.accountBytes), s(k, "node_account"))
        }
        for (k, other) in [(keys[0], keys[1]), (keys[1], keys[0])] {
            let key = try NodeKey(typed: hex(k, "typed_key")), proof = hex(k, "proof_of_ownership"), b = k["bodies"] as! [String: Any]
            XCTAssertEqual(Enc.hex(NodeKeys.registerBody(key, ownerAccount: owner, lockedBalance: locked, proof: proof)), s(b, "registration"))
            XCTAssertEqual(Enc.hex(try NodeKeys.updateBody(currentKeyHash: key.hash, lockedBalance: locked, proof: proof)), s(b, "update_stake"))
            XCTAssertEqual(Enc.hex(try NodeKeys.updateBody(currentKeyHash: key.hash, lockedBalance: locked, proof: hex(other, "proof_of_ownership"), newKey: NodeKey(typed: hex(other, "typed_key")))), s(b, "update_key_change"))
            XCTAssertEqual(Enc.hex(try NodeKeys.removeBody(keyHash: key.hash)), s(b, "removal")); XCTAssertEqual(Enc.hex(try NodeKeys.claimBody(keyHash: key.hash, proof: proof)), s(b, "claim"))
        }
        let node = try NodeKeys.keyPair(s(keys[0], "secret_text"))
        XCTAssertEqual(Enc.hex(node.nodeKey!.typed), s(keys[0], "typed_key"))
        XCTAssertEqual(Enc.hex(NodeKeys.proofOfOwnership(ownerAccount: owner, node: node, block)), s(keys[0], "proof_of_ownership"))
        XCTAssertEqual(Enc.hex(node.signDigest(hex(c, "duty_digest"))), s(keys[0], "duty_signature"))
        let sig = d["signature"] as! [String: Any]
        XCTAssertEqual(Enc.hex(NodeKeys.sign(domain: s(sig, "domain"), hex(sig, "message"), try NodeKeys.keyPair(s(sig, "secret_text")))), s(sig, "typed_signature"))
        let invalid = d["invalid"] as! [String: Any]
        for n in invalid["typed_keys"] as! [[String: Any]] { XCTAssertThrowsError(try NodeKey(typed: hex(n, "typed_key")), s(n, "case")) }
        for n in invalid["secret_texts"] as! [[String: Any]] { XCTAssertThrowsError(try NodeKeys.keyPair(s(n, "text")), s(n, "case")) }
    }

    func testNodeProofLines() throws {
        let d = try load("node-keys.json")
        for g in d["proof_lines"] as! [[String: Any]] {
            let p = try NodeProof(line: "  " + s(g, "line") + "\n")
            XCTAssertEqual([Enc.hex(p.key.typed), Enc.hex(p.message), Enc.hex(p.signature), String(p.blockHeight)],
                           [s(g, "typed_key"), s(g, "message"), s(g, "signature"), String(i64(g["block_height"]))], s(g, "case"))
            XCTAssertEqual(NodeProof.write(p.key, proof: p.proof), s(g, "line"), s(g, "case"))
        }
        for n in (d["invalid"] as! [String: Any])["proof_lines"] as! [[String: Any]] { XCTAssertThrowsError(try NodeProof(line: s(n, "line")), s(n, "case")) }
        let checks = d["proof_checks"] as! [[String: Any]]
        XCTAssertEqual(checks.count, 17)
        for c in checks {
            var code = 0
            let tip: UInt32? = c["tip_height"] is NSNumber ? UInt32(i64(c["tip_height"])) : nil
            let proof = try NodeProof(line: s(c, "line"))
            do { try proof.check(account: Enc.unhex(s(c, "account"))!, tipHeight: tip) } catch let e as ToolError { code = e.code }
            XCTAssertEqual(code, Int(i64(c["exit_code"])), s(c, "case"))
            if code == 0 { XCTAssertEqual(proof.verifiedHere, c["proof_verified"] as? Bool, s(c, "case")) }
        }
        // a public key or an R of small order: refused, whatever the equation says (S = 0 and R = the identity fit the identity key)
        let points = d["small_order_points"] as! [String]
        XCTAssertEqual(Ed25519.smallOrder.map { Enc.hex($0) }.sorted(), points.sorted())
        let one = Enc.unhex(points[0])!
        XCTAssertFalse(Ed25519.verify(Array("any message".utf8), one + [UInt8](repeating: 0, count: 32), one))
    }

    func testRegistryKeyProofs() throws {
        let proofs = try load("node-keys.json")["key_proofs"] as! [[String: Any]]
        XCTAssertEqual(proofs.count, 2)
        for k in proofs {
            let def = Spec.command(s(k, "command"))!, kind = Custom.registryKeyProof[def.command]!
            let message = Custom.registryKeyProofMessage(tag: kind.tag, genesisHash: Enc.unhex(s(k, "genesis"))!, senderAccount: Enc.unhex(s(k, "sender_account"))!,
                                                         body: Enc.unhex(s(k, "body_without_proof"))!)
            XCTAssertEqual([kind.tag, Enc.hex(message)], [s(k, "tag"), s(k, "message")])
            XCTAssertEqual(Enc.hex(try KeyPair(hex: s(k, "registered_seed")).sign(message)), s(k, "key_proof"))
            XCTAssertEqual(def.body.last?.name, "key_proof")
        }
    }

    func testChainLayout() throws {
        let d = try load("node-keys.json")
        for c in d["chain_info"] as! [[String: Any]] { XCTAssertEqual(NodeKeys.typedNodeKeys(JSON(any: c["info"]), feeParams: c["fee_params"] is NSNull || c["fee_params"] == nil ? nil : JSON(any: c["fee_params"])), c["typed_node_keys"] as? Bool, s(c, "case")) }
        for c in d["layout_cases"] as! [[String: Any]] {
            XCTAssertEqual(NodeKeys.isNodeCommand(s(c, "command")), c["node_command"] as? Bool, s(c, "case"))
            var code = 0
            do { try NodeKeys.checkLayout(Spec.command(s(c, "command"))!, params(c), typed: c["typed_node_keys"] as? Bool) } catch let e as ToolError { code = e.code }
            XCTAssertEqual(code, c["refused"] as! Bool ? 2 : 0, s(c, "case"))
        }
    }

    func testANodeNameIsNoAccount() throws {
        let d = try load("node-keys.json")
        func refused(_ name: String, _ block: () throws -> Void) {
            XCTAssertThrowsError(try block(), name) { e in
                let message = T.message(e)
                XCTAssertTrue(message.contains("a node's name") || message.contains("a node's own account"), "\(name): \(e)")
            }
        }
        for c in d["account_texts"] as! [[String: Any]] {
            let name = s(c, "case"), text = s(c, "text"), chain = s(c, "chain")
            if c["account"] as! Bool { XCTAssertEqual(try Address.parseAccount(text, chain: chain).bytes, try Address.parse(text, chain: chain).bytes, name); continue }
            refused(name) { _ = try Address.parseAccount(text, chain: chain) }
            refused("\(name), approver") { _ = try Escrow(approver: text, commission: 0, timeout: 1, instruction: "").bytes() }
            refused("\(name), approver in the payload") { _ = try Escrow(approver: text, commission: 0, timeout: 1, instruction: "").payload() }
        }
        let sender = try KeyPair(hex: String(repeating: "11", count: 32))
        let ctx = try SigningContext.of(s((d["transactions"] as! [[String: Any]])[0], "genesis"))
        let cases = d["account_params"] as! [[String: Any]]
        XCTAssertFalse(cases.isEmpty)
        for c in cases {
            let name = s(c, "case"), def = try XCTUnwrap(Spec.command(s(c, "command")), name), p = params(c)
            let param = try XCTUnwrap(def.params.first { $0.name == s(c, "param") }, name)
            refused(name) { _ = try Body.validateParam(param, p[s(c, "param")]!) }
            refused("\(name), body") {
                if def.custom == "multisig" || def.custom == "settle" { _ = try Custom.body(Custom.Input(def: def, params: p, sender: sender, ctx: ctx, timestamp: 1, block: nil)) }
                else { _ = try Body.build(def, p, Body.Context(sender: sender, files: [:])) }
            }
        }
    }

    func testClaimNoticeRefusals() throws {
        let v = (try load("transactions-all.json")["vectors"] as! [[String: Any]]).first { s($0, "name") == "claim-node/other-claimer" }!
        let node = try KeyPair(hex: params(v)["node_privkey"]!).publicKey, claimer = try KeyPair(hex: s(v, "key")).accountBytes
        let nodes = ((v["node_registry"] as! [String: Any])["nodes"] as! [[String: Any]]).map { n -> [String: Any] in var m = n; m["account_address"] = ""; return m }
        for (registry, why) in [(["nodes": [Any]()] as [String: Any], "not in the node's registry"), (["nodes": nodes] as [String: Any], "no owner account")] {
            XCTAssertThrowsError(try Custom.claimNotice(JSON(any: registry), nodePublicKey: node, claimer: claimer), why) { e in
                XCTAssertTrue((e as? ToolError)?.message.contains(why) == true, "\(e)")
            }
        }
        // the notice of another account's claim, in the words of the node of 0.7.2; the owner's own claim carries none
        let registry = JSON(any: v["node_registry"]), listed = ((v["node_registry"] as! [String: Any])["nodes"] as! [[String: Any]]).first { s($0, "node_public_key") == Enc.hex(node) }
        let owner = try XCTUnwrap(Enc.unhex(s(try XCTUnwrap(listed), "account_address")))
        XCTAssertEqual(try Custom.claimNotice(registry, nodePublicKey: node, claimer: claimer).message,
                       "Claim on your node \(Enc.hex(node)). It executes 40,320 blocks after the block that carries this claim, unless you remove the node with your owner key.")
        XCTAssertTrue(try Custom.claimNotice(registry, nodePublicKey: node, claimer: claimer, delayBlocks: 1234567).message.contains("It executes 1,234,567 blocks after"))
        XCTAssertEqual(try Custom.claimNotice(registry, nodePublicKey: node, claimer: owner).message, "")
    }

    func testTransactionId() { XCTAssertEqual(Transaction.id(Enc.unhex("4ac2d11be8fe534bf2b2776fa7c1a3ece08e17f3b71e8d796545f5edde8b86fa")!), 5427962248764179018) }

    func testCliOfflineReproducesEveryVector() throws {
        let all = (try load("transactions.json")["vectors"] as! [[String: Any]]) + (try load("transactions-all.json")["vectors"] as! [[String: Any]])
            + (try load("node-keys.json")["transactions"] as! [[String: Any]])
        XCTAssertEqual(all.count, 118)
        var ran = 0
        for v in all {
            let def = try XCTUnwrap(Spec.command(s(v, "command")), s(v, "name"))
            if def.needs_node || def.params.contains(where: { $0.kind == "file" }) { continue }   // these need a node or a file: scripts/check-commands-cli.py runs them
            ran += 1
            let p = params(v)
            var args = [def.command, s(v, "key")]
            for pd in def.params.dropFirst() { if def.command == "liquid-payment" && pd.name == "token_id" { continue }; args.append(p[pd.name] ?? pd.default ?? "") }
            args += ["--fee", String(i64(v["fee"])), "--timestamp", String(i64(v["timestamp"])), "--genesis", s(v, "genesis"), "--offline"] + T.optionArgs(v, def)
            if let m = v["message"] as? String, !m.isEmpty { args += ["--message", m] }
            if let e = v["escrow"] as? [String: Any] {
                args += ["--escrow-approver", s(e, "approver"), "--escrow-commission", String(i64(e["commission"])), "--escrow-timeout", String(i64(e["timeout"]))]
                if !s(e, "instruction").isEmpty { args += ["--escrow-instruction", s(e, "instruction")] }
            }
            if def.command == "liquid-payment", let t = p["token_id"], t != "0" { args += ["--token", t] }
            let (code, out, err) = cli(args)
            XCTAssertEqual(code, 0, "\(s(v, "name")): \(out)\(err)")
            let j = json(out); let e = v["expected"] as! [String: Any]
            XCTAssertEqual(j["transaction_hash"] as? String, s(e, "transaction_hash"), s(v, "name"))
            XCTAssertEqual(j["unsigned_bytes"] as? String, s(e, "unsigned_bytes"), s(v, "name"))
            XCTAssertEqual(canonical(j["payload"] ?? ""), canonical(e["payload"]!), s(v, "name"))
        }
        XCTAssertGreaterThan(ran, 90, "\(ran) vectors ran")
    }

    /// Every case of cli.json and the `cli` cases of node-keys.json, with all they state: the exit code, error_class, error_has,
    /// output_has, stderr and output_excludes. A field this suite does not know fails the case.
    func testCliExitCodes() throws {
        let cases = try load("cli.json")["vectors"] as! [[String: Any]], node = try load("node-keys.json")["cli"] as! [[String: Any]]
        XCTAssertEqual(cases.count, 164); XCTAssertEqual(node.count, 97)
        let known: Set<String> = ["case", "args", "stdin", "exit_code", "error_class", "success", "output_excludes", "error_has", "env", "output_has", "stderr"]
        var compared = ["error_class": 0, "error_has": 0, "output_has": 0, "stderr": 0, "output_excludes": 0, "success": 0]
        for c in cases + node {
            let name = s(c, "case")
            XCTAssertTrue(Set(c.keys).isSubset(of: known), "\(name): \(Set(c.keys).subtracting(known))")
            var env: [String: String] = [:]
            for (k, x) in c["env"] as? [String: Any] ?? [:] { env[k] = try XCTUnwrap(x as? String, name) }
            let (code, out, err) = cli(try XCTUnwrap(c["args"] as? [String], name), stdin: c["stdin"] as? String ?? "", env: env)
            XCTAssertEqual(Int64(code), i64(c["exit_code"]), "\(name): \(out)\(err)")
            let j = json(out)
            if let cls = c["error_class"] as? String { XCTAssertEqual(j["error_class"] as? String, cls, name); compared["error_class"]! += 1 }
            if let ok = c["success"] as? Bool, !j.isEmpty { XCTAssertEqual(j["success"] as? Bool, ok, name); compared["success"]! += 1 }
            for (k, x) in c["output_has"] as? [String: Any] ?? [:] { XCTAssertEqual(canonical(j[k] ?? "(absent)"), canonical(x), "\(name): \(k)"); compared["output_has"]! += 1 }
            if let words = c["error_has"] as? String { XCTAssertTrue((j["error"] as? String ?? "").contains(words), "\(name): \(out)"); compared["error_has"]! += 1 }
            if let want = c["stderr"] as? String {
                // the line that says a default fee is assumed is left out, as the vectors were made without it
                let lines = err.split(separator: "\n", omittingEmptySubsequences: false).dropLast().map { $0 + "\n" }.filter { !($0.hasPrefix("fee: ") && $0.contains("assumed")) }
                XCTAssertEqual(lines.joined(), want, name); compared["stderr"]! += 1
            }
            for secret in c["output_excludes"] as? [String] ?? [] { XCTAssertFalse((out + err).contains(secret), "\(name): a private key is in the output"); compared["output_excludes"]! += 1 }
        }
        XCTAssertEqual(compared["error_has"], 79); XCTAssertEqual(compared["stderr"], 7); XCTAssertGreaterThanOrEqual(compared["output_excludes"]!, 160)
        XCTAssertGreaterThan(compared["error_class"]!, 200); XCTAssertGreaterThanOrEqual(compared["output_has"]!, 11)
    }

    func testCliMessages() throws {
        let d = try load("messages.json")
        let chain = s((d["vectors"] as! [[String: Any]])[0], "genesis_hash")
        for v in d["vectors"] as! [[String: Any]] {   // ZBC-MSG-v2 needs the chain: --genesis (or a node)
            let hexIn = v["hex_input"] as? Bool == true
            let msg = hexIn ? s(v, "message_hex") : s(v, "message")
            let flag = (hexIn ? ["--hex"] : []) + ["--genesis", s(v, "genesis_hash")]
            let (code, out, _) = cli(["sign-message", s(v, "seed"), msg] + flag)
            XCTAssertEqual(code, 0, out); let j = json(out)
            XCTAssertEqual([s(j, "signature"), s(j, "scheme"), s(j, "genesis_hash")], [s(v, "signature"), "ZBC-MSG-v2", s(v, "genesis_hash")])
            let (code2, out2, _) = cli(["verify-message", s(v, "address"), msg, s(v, "signature")] + flag)
            XCTAssertEqual(code2, 0, out2); let j2 = json(out2)
            XCTAssertEqual(j2["valid"] as? Bool, true); XCTAssertEqual(s(j2, "scheme"), "ZBC-MSG-v2")
        }
        // sign-message refuses to sign without a chain: 'v1' names no genesis, and an unreachable node gives none.
        let v0 = (d["vectors"] as! [[String: Any]])[0]
        XCTAssertEqual(cli(["sign-message", s(v0, "seed"), s(v0, "message"), "--genesis", "v1"]).0, ExitCode.usage)
        XCTAssertEqual(cli(["sign-message", s(v0, "seed"), s(v0, "message"), "--api", "http://127.0.0.1:9", "--timeout", "2"]).0, ExitCode.nodeUnreachable)
        // ZBC-MSG-v1 signatures verify until 2026-12-01T00:00:00Z (with or without a chain), then exit 10.
        let sunsetPassed = Int64(Date().timeIntervalSince1970) >= Message.v1Sunset
        for v in d["legacy_v1"] as! [[String: Any]] {
            let hexIn = v["hex_input"] as? Bool == true
            let msg = hexIn ? s(v, "message_hex") : s(v, "message")
            let flag = hexIn ? ["--hex"] : []
            for genesis in [chain, "v1"] {
                let (code, out, _) = cli(["verify-message", s(v, "address"), msg, s(v, "signature"), "--genesis", genesis] + flag)
                let j = json(out)
                if sunsetPassed { XCTAssertEqual(code, ExitCode.verifyFailed, out); XCTAssertEqual(j["valid"] as? Bool, false) }
                else { XCTAssertEqual(code, 0, out); XCTAssertEqual(j["valid"] as? Bool, true); XCTAssertEqual(s(j, "scheme"), Message.schemeV1Accepted); XCTAssertEqual(s(j, "digest"), s(v, "digest")) }
            }
        }
        for n in d["invalid"] as! [[String: Any]] {
            let genesis = Enc.isHex(s(n, "genesis_hash"), 64) ? ["--genesis", s(n, "genesis_hash")] : []
            XCTAssertEqual(Int64(cli(["verify-message", s(n, "address"), s(n, "message"), s(n, "signature")] + genesis).0), i64(n["exit_code"]), s(n, "case"))
        }
    }

    func testCliJsonInputAndEnvKey() throws {
        let v = (try load("transactions.json")["vectors"] as! [[String: Any]])[0]; let p = params(v); let e = v["expected"] as! [String: Any]
        let stdin = JSONText.encode([("sender_privkey", s(v, "key")), ("recipient", p["recipient"]!), ("amount", p["amount"]!), ("fee", i64(v["fee"])), ("timestamp", i64(v["timestamp"])), ("offline", true)])
        let (code, out, err) = cli(["send-zbc", "--json-input", "--genesis", s(v, "genesis")], stdin: stdin)
        XCTAssertEqual(code, 0, out + err); XCTAssertEqual(json(out)["transaction_hash"] as? String, s(e, "transaction_hash"))
        for args in [[p["recipient"]!, p["amount"]!], ["-", p["recipient"]!, p["amount"]!]] {
            let (c2, o2, e2) = cli(["send-zbc"] + args + ["--timestamp", String(i64(v["timestamp"])), "--genesis", s(v, "genesis"), "--offline"], env: ["ZBC_KEY": s(v, "key")])
            XCTAssertEqual(c2, 0, o2 + e2); XCTAssertEqual(json(o2)["transaction_hash"] as? String, s(e, "transaction_hash"))
        }
    }

    func testCliUnreachableNode() throws {
        let v = (try load("transactions.json")["vectors"] as! [[String: Any]])[0]; let p = params(v)
        let (code, out, _) = cli(["send-zbc", s(v, "key"), p["recipient"]!, "1", "--api", "http://127.0.0.1:9", "--genesis", "v1", "--timeout", "2"])
        XCTAssertEqual(code, 3, out); XCTAssertEqual(json(out)["error_class"] as? String, "node_unreachable")
    }

    func testEncryption() throws {
        let d = try load("encryption.json")
        for k in d["keys"] as! [[String: Any]] {
            XCTAssertEqual(Enc.hex(Encryption.ed25519PublicKeyToX25519(Enc.unhex(s(k, "public_key"))!)!), s(k, "x25519_public_key"))
            XCTAssertEqual(Enc.hex(Encryption.ed25519SeedToX25519(Enc.unhex(s(k, "seed"))!)), s(k, "x25519_secret_key"))
            XCTAssertEqual(Enc.hex(Encryption.x25519Base(Enc.unhex(s(k, "x25519_secret_key"))!)!), s(k, "x25519_public_key"))
        }
        for v in d["sealed"] as! [[String: Any]] {
            let f = Encryption.seal(Enc.unhex(s(v, "plaintext_hex"))!, recipientPublicKey: Enc.unhex(s(v, "recipient_public_key"))!, ephemeralSecretKey: Enc.unhex(s(v, "ephemeral_secret_key"))!)!
            XCTAssertEqual(Enc.hex(f), s(v, "message_field"), s(v, "name"))
            XCTAssertEqual(Enc.hex(Encryption.openSealed(f, recipientSeed: Enc.unhex(s(v, "recipient_seed"))!)!), s(v, "plaintext_hex"), s(v, "name"))
        }
        for v in d["samples"] as! [[String: Any]] {
            XCTAssertEqual(Enc.hex(Encryption.openSealed(Enc.unhex(s(v, "message_field"))!, recipientSeed: Enc.unhex(s(v, "recipient_seed"))!)!), s(v, "plaintext_hex"), s(v, "name"))
        }
        for v in d["invalid"] as! [[String: Any]] {
            if let f = Enc.unhex(s(v, "message_field")) { XCTAssertNil(Encryption.openSealed(f, recipientSeed: Enc.unhex(s(v, "recipient_seed"))!), s(v, "case")) }
        }
        let kp = try KeyPair(hex: s((d["keys"] as! [[String: Any]])[0], "seed"))
        let f = Encryption.seal(Array("round trip".utf8), recipientPublicKey: kp.publicKey)!
        XCTAssertEqual(f.count, 10 + Encryption.sealedOverhead)
        XCTAssertEqual(Encryption.openSealed(f, recipientSeed: kp.seed), Array("round trip".utf8))
    }

    func testCliEncryptAndDecrypt() throws {
        let d = try load("encryption.json")
        let seed = s((d["keys"] as! [[String: Any]])[0], "seed")
        let smp = (d["samples"] as! [[String: Any]])[0]
        let (rc, out, err) = cli(["send-zbc", seed, s(smp, "recipient_address"), "1", "--message", s(smp, "plaintext"), "--encrypt", "--genesis", "v1", "--offline"])
        XCTAssertEqual(rc, 0, out + err)
        let j = json(out)
        XCTAssertEqual(s(j, "message"), s(smp, "plaintext"))
        let field = s(j["payload"] as! [String: Any], "message_hex")
        XCTAssertTrue(field.hasPrefix("5a424531") && field.utf8.count == 2 * (s(smp, "plaintext").utf8.count + 52))
        let (rc2, out2, err2) = cli(["decrypt-message", s(smp, "recipient_seed"), field])
        XCTAssertEqual(rc2, 0, out2 + err2)
        XCTAssertEqual(s(json(out2), "message"), s(smp, "plaintext"))
        for v in d["samples"] as! [[String: Any]] {
            let (c, o, _) = cli(["decrypt-message", s(v, "recipient_seed"), s(v, "message_field")])
            XCTAssertEqual(c, 0, s(v, "name")); XCTAssertEqual(s(json(o), "message_hex"), s(v, "plaintext_hex"), s(v, "name"))
        }
        for v in d["invalid"] as! [[String: Any]] {
            let (c, o, _) = cli(["decrypt-message", s(v, "recipient_seed"), s(v, "message_field")])
            XCTAssertEqual(Int64(c), i64(v["exit_code"]), s(v, "case") + ": " + o)
            XCTAssertEqual(s(json(o), "error_class"), s(v, "error_class"), s(v, "case"))
        }
        let (c3, _, _) = cli(["send-zbc", seed, "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "1", "--message", "x", "--encrypt", "--genesis", "v1", "--offline"])
        XCTAssertEqual(c3, 2)
    }

    /// The bodies no vector of transactions-all.json holds, because their command reads a file, draws keys or asks a node:
    /// built by the library and compared with what spec/vectors/commands.json records as signed or posted. The batches (the
    /// count before the lines), the five facts of escrow-approve-when (a draw is one zero byte, not an absent field), a
    /// voucher creation against the layout of commands.md 4.1, and the three that ask a node through the command line.
    func testTheBodiesOfTheCommandsThatReadAFileOrANode() throws {
        let file = try T.load("commands.json")
        let cases = T.list(file, "vectors"), genesis = T.s(file, "genesis")
        let sender = try KeyPair(hex: T.s(file["seeds"] as? [String: Any] ?? [:], "sender")), ctx = try SigningContext.of(genesis)
        func args(_ c: [String: Any]) -> [String] { c["args"] as? [String] ?? [] }
        func expected(_ c: [String: Any]) -> [String: Any] { c["expected"] as? [String: Any] ?? [:] }
        func taken(_ c: [String: Any]) -> Bool { T.i64(expected(c)["exit_code"]) == 0 && expected(c)["exit_code"] != nil }
        // -- the batches
        var batches = 0, posted = 0
        for c in cases where Commands.batchMax[args(c).first ?? ""] != nil && taken(c) {
            let command = args(c)[0], per = Commands.batchMax[command]!, name = T.s(c, "case")
            let files = c["files"] as? [String: String] ?? [:]
            let content = try XCTUnwrap(files.first { args(c)[2] == "{file:\($0.key)}" }?.value, name)
            let chain = args(c).firstIndex(of: "--chain").map { args(c)[$0 + 1] } ?? ""
            let acts = try Commands.readBatch(command, name: "f", content: Array(content.utf8), chain: chain)
            let rows = T.list(expected(c)["output"] as? [String: Any] ?? [:], "transactions")
            let sent = expected(c)["posted"] as? [[String: Any]] ?? []
            XCTAssertEqual(rows.count, (acts.count + per - 1) / per, name)
            for (i, row) in rows.enumerated() {
                let part = Array(acts[(i * per)..<min((i + 1) * per, acts.count)])
                let body = Commands.batchBody(command, part)
                XCTAssertEqual(T.i64(row["actions"]), Int64(part.count), name)
                let sum = part.reduce(Int64(0) as Int64?) { s, a in s.flatMap { let (n, over) = $0.addingReportingOverflow(a.amount); return over ? nil : n } }
                XCTAssertEqual((row["total_amount"] as? NSNumber)?.int64Value, sum, name)   // more than 64 bits hold: no member at all
                if let bytes = row["transaction_bytes"] as? String {   // signed offline: the body stands in the bytes after its length
                    XCTAssertTrue(bytes.contains(Enc.hex(LE.u32(UInt32(body.count)) + body)), "\(name), transaction \(i + 1): the body")
                    batches += 1
                } else if i < sent.count {
                    XCTAssertEqual(T.s(sent[i], "transaction_body_bytes"), Enc.hex(body), "\(name), transaction \(i + 1): the body")
                    posted += 1
                }
            }
        }
        XCTAssertGreaterThanOrEqual(batches, 6); XCTAssertGreaterThanOrEqual(posted, 2)
        // -- a fact that approves an escrow
        let def = try XCTUnwrap(Spec.command("escrow-approve-when"))
        var facts: [String: Int] = [:], draw = false
        for c in cases where args(c).first == "escrow-approve-when" && taken(c) {
            let name = T.s(c, "case"), out = expected(c)["output"] as? [String: Any] ?? [:]
            let want = try XCTUnwrap(out["body_hex"] as? String, name)
            let given = Array(args(c).dropFirst(2).prefix { !$0.hasPrefix("--") })
            var v: [String: String] = [:]
            for (p, x) in zip(def.params.dropFirst(), given) { v[p.name] = x }
            let chain = args(c).firstIndex(of: "--chain").map { args(c)[$0 + 1] } ?? ""
            let built = try Commands.build(def, v, sender: sender, ctx: ctx, chain: chain, client: nil, messageBytes: 0, escrowGiven: false)
            XCTAssertEqual(Enc.hex(built.body), want, name)
            XCTAssertEqual(built.type, def.type, name); XCTAssertEqual(built.recipient, [], name)
            facts[v["fact"] ?? "", default: 0] += 1
            if v["fact"] == "app" && (v["b"] ?? "").isEmpty { draw = true; XCTAssertTrue(want.hasSuffix("050000000000000000"), name) }
        }
        XCTAssertEqual(facts.keys.sorted(), ["app", "escrow", "event", "height", "payment"]); XCTAssertTrue(draw, "no case of a draw")
        // -- a voucher creation: u32le(lifetime) ‖ u16le(count) ‖ [u64le(token) when not 0] ‖ per voucher key (32) ‖ u64le(amount)
        let keys = [try KeyPair(hex: T.rep("11", 32)).publicKey, try KeyPair(hex: T.rep("22", 32)).publicKey]
        let entries = keys.map { (key: $0, amount: Int64(10000000)) }, each = keys.map { Enc.hex($0) + "8096980000000000" }.joined()
        XCTAssertEqual(Enc.hex(Commands.voucherCreateBody(lifetimeBlocks: 172800, tokenId: 0, entries: entries)), "00a30200" + "0200" + each)
        XCTAssertEqual(Enc.hex(Commands.voucherCreateBody(lifetimeBlocks: 172800, tokenId: -42, entries: entries)), "00a30200" + "0200" + "d6ffffffffffffff" + each)
        XCTAssertEqual(Enc.hex(Commands.voucherCreateBody(lifetimeBlocks: 1, tokenId: 0, entries: Array(entries.prefix(1)))), "01000000" + "0100" + Enc.hex(keys[0]) + "8096980000000000")
        // -- the three that ask a node: what is posted, whole
        for name in ["voucher-claim", "allowance-reply", "fund a request, from the node"] {
            let c = try XCTUnwrap(cases.first { T.s($0, "case") == name }, name)
            let answers = c["node"] as? [String: Any] ?? [:]
            let node = TestNode { r in
                if r.method == "POST" { return .init(200, "{\"status\": \"staging\", \"transaction_hash\": \"\((try? T.hashOf(r.json)) ?? "")\"}") }
                guard let a = answers["\(r.method) \(r.path)"] as? [Any], a.count == 2, let data = try? JSONSerialization.data(withJSONObject: a[1]) else { return .init(404, "{\"error\": \"not found\"}") }
                return .init(Int(T.i64(a[0])), Array(data))
            }
            defer { node.stop() }
            let (rc, out, _) = T.cli(args(c) + ["--api", node.url], env: c["env"] as? [String: String] ?? [:])
            XCTAssertEqual(rc, 0, "\(name): \(out)")
            XCTAssertEqual(T.canonical(node.posted), T.canonical(try XCTUnwrap(expected(c)["posted"], name)), name)
            for (k, x) in expected(c)["output"] as? [String: Any] ?? [:] { XCTAssertEqual(T.canonical(T.json(out)[k] ?? NSNull()), T.canonical(x), "\(name), field \(k)") }
        }
    }

    /// spec/cli-contract.md 4: a 64-hex key typed in every wrong position of every command (each argument, each option's value, the
    /// command itself, an option's name, each field of --json-input), as typed and in capitals with 0x. Whatever the tool then says
    /// on standard output and standard error, it does not say the key.
    func testNoRefusalRepeatsATypedKey() throws {
        let key = String(repeating: "3a7c", count: 16)   // no key of the vectors
        let seed = String(repeating: "11", count: 32), genesis = String(repeating: "ab", count: 32)
        var runs = 0, refusals = 0
        // a voucher-create that is taken writes its QR texts beside the caller: in a folder of this test's own, removed at its end
        let folder = try T.folder(), before = FileManager.default.currentDirectoryPath
        XCTAssertTrue(FileManager.default.changeCurrentDirectoryPath(folder))
        defer { _ = FileManager.default.changeCurrentDirectoryPath(before); try? FileManager.default.removeItem(atPath: folder) }
        func check(_ args: [String], stdin: String = "", env: [String: String] = [:], _ what: String) {
            let (code, out, err) = cli(args, stdin: stdin, env: env)
            runs += 1
            guard code != 0 else { return }
            refusals += 1
            XCTAssertFalse((out + err).lowercased().contains(key), "\(what): the key is repeated: \(out)\(err)")
        }
        for def in Spec.commands {
            let names = def.params.map { $0.name }
            var args = [def.command] + def.params.enumerated().map { i, p in i == 0 ? seed : (def.example[p.name] ?? p.default ?? "") }
            let tail = ["--fee", "1000", "--timestamp", "1700000000", "--chain", "zbc", "--message", "m", "--escrow-approver", KeyPair.random().address,
                        "--escrow-timeout", "1800000000", "--escrow-commission", "1", "--escrow-instruction", "i", "--timeout", "5", "--api", "http://127.0.0.1:9", "--genesis", genesis, "--offline"]
            args += tail
            for typed in [key, "0x" + key.uppercased()] {
                for i in 0..<args.count where args[i] != "--offline" && args[i] != "--genesis" && !(i > 0 && args[i - 1] == "--genesis") {
                    var a = args; a[i] = typed   // a genesis hash of 64 hex is one, and the answer names it
                    check(a, "\(def.command), argument \(i)")
                }
                check(Array(args[..<(1 + names.count)]) + [typed] + tail, "\(def.command), the positional fee")
                check(Array(args[..<(1 + names.count)]) + ["1000", typed] + tail, "\(def.command), the positional URL")
                check(Array(args[..<(1 + names.count)]) + ["1000", "http://127.0.0.1:9", typed] + tail, "\(def.command), a third extra argument")
                check(args + ["--" + typed], "\(def.command), as an option")
                check(args + ["--" + typed + "=1"], "\(def.command), as an option with a value")
                check(args + ["--genesis", typed + "zz"], "\(def.command), in a genesis that is none")
                check(args.dropLast(3) + ["--offline"], env: ["ZOOBC_GENESIS_HASH": typed + "zz"], "\(def.command), in ZOOBC_GENESIS_HASH")
                check(args, env: ["ZBC_TIMEOUT": typed, "ZBC_API": "ftp://" + typed], "\(def.command), in the environment")
                var fields: [(String, Any)] = zip(names, args[1...]).map { ($0.0, $0.1) } + [("fee", "1000"), ("timestamp", "1700000000")]
                for extra in ["fee", "timestamp", "timeout_seconds", "api_url", "message"] + names {
                    var f = fields.filter { $0.0 != extra }; f.append((extra, typed))
                    check([def.command, "--json-input", "--genesis", genesis, "--offline"], stdin: JSONText.encode(f), "\(def.command), field \(extra)")
                }
                fields.append(("escrow", [("approver", typed), ("timeout", typed), ("commission", typed), ("instruction", "i")] as [(String, Any)]))
                check([def.command, "--json-input", "--genesis", genesis, "--offline"], stdin: JSONText.encode(fields), "\(def.command), the escrow's fields")
                check([def.command, "--json-input", "--genesis", genesis, "--offline"], stdin: "{\"" + typed + "\": 1,", "\(def.command), JSON that is none")
            }
        }
        for typed in [key, "0x" + key.uppercased(), "--" + key] {
            check([typed], "the key as the command"); check([typed, "--verbose"], "the key as the command, --verbose"); check(["help", typed], "the key after help")
        }
        for cmd in ["sign-message", "verify-message", "decrypt-message"] {
            for typed in [key, "0x" + key.uppercased()] {
                for i in 1...3 {
                    var a = [cmd, seed, "aa", "bb"]; a[i] = typed
                    check(a + ["--genesis", genesis, "--verbose"], "\(cmd), argument \(i)"); check(a + ["--genesis", typed + "0"], "\(cmd), the genesis")
                    check(a + ["--hex", "--genesis", genesis], "\(cmd), argument \(i) with --hex")
                }
            }
        }
        XCTAssertGreaterThan(refusals, 500, "\(runs) runs")
        // the same over every recorded command (the sweep of the Python suite): a key in the place of every argument and of every field
        // of --json-input, as typed and in capitals with 0x
        let (examples, exampleRefusals) = (runs, refusals)
        for v in (try load("transactions.json")["vectors"] as! [[String: Any]]) + (try load("transactions-all.json")["vectors"] as! [[String: Any]])
            + (try load("node-keys.json")["transactions"] as! [[String: Any]]) {
            let def = try XCTUnwrap(Spec.command(s(v, "command")), s(v, "name"))
            if def.needs_node || def.params.contains(where: { $0.kind == "file" }) { continue }
            let p = params(v), names = def.params.dropFirst().map { $0.name }
            var args = [def.command, s(v, "key")] + def.params.dropFirst().map { p[$0.name] ?? $0.default ?? "" }
            args += ["--fee", String(i64(v["fee"])), "--timestamp", String(i64(v["timestamp"])), "--genesis", s(v, "genesis"), "--offline"] + T.optionArgs(v, def)
            for i in 2..<args.count where args[i] != "--offline" && args[i] != "--genesis" && args[i - 1] != "--genesis" {
                for typed in [key, "0x" + key.uppercased()] {
                    var a = args; a[i] = typed
                    check(a, "\(s(v, "name")), argument \(i)")
                }
            }
            var fields: [(String, Any)] = zip([def.params[0].name] + names, args[1..<(2 + names.count)]).map { ($0.0, $0.1 as Any) }
            fields += [("fee", String(i64(v["fee"]))), ("timestamp", i64(v["timestamp"]))]
            for (k, _) in fields.dropFirst() {
                var f = fields; Fields.put(&f, k, key)
                check([def.command, "--json-input", "--genesis", s(v, "genesis"), "--offline"] + T.optionArgs(v, def), stdin: T.dumps(f), "\(s(v, "name")), field \(k)")
            }
        }
        // a batch stopped before signing puts the refusal into a row of its summary: the same filter there. The price above the
        // ceiling names --api as typed, with a key that stands in its path.
        let dear = TestNode { r in r.route.hasSuffix("/api/v1/blockchain/estimate-fee") ? .init(200, "{\"minimum_fee\": 500000001}") : .init(404, "{\"error\": \"not found\"}") }
        defer { dear.stop() }
        let receiver = try KeyPair(hex: String(repeating: "22", count: 32)).address
        try "\(receiver),1\n\(receiver),2\n".write(toFile: folder + "/p.csv", atomically: true, encoding: .utf8)
        for (command, sentence) in [("send-zbc-batch", true), ("send-zbc", false)] {
            let (rc, out, err) = T.cli([command, seed] + (sentence ? [folder + "/p.csv"] : [receiver, "5"]) + ["--genesis", genesis, "--timestamp", "1700000000", "--api", dear.url + "/" + key])
            XCTAssertEqual(rc, 2, out)
            XCTAssertFalse((out + err).lowercased().contains(key), "\(command): the key is repeated: \(out)\(err)")
            let said = sentence ? T.s(T.list(T.json(out), "transactions").first ?? [:], "error") : T.s(T.json(out), "error")
            XCTAssertTrue(said.contains("/<64 hex characters, not repeated: they may be a key> names a fee of 500000001"), out)
        }
        XCTAssertGreaterThan(runs - examples, 1500, "the recorded commands: \(runs - examples) runs")
        XCTAssertGreaterThan(refusals - exampleRefusals, 1300, "the recorded commands: \(refusals - exampleRefusals) refusals of \(runs - examples) runs")
        // the rule itself: what was typed, what holds it and what it holds; a hash nobody typed stays
        let other = String(repeating: "cd", count: 32), short = String(repeating: "ab", count: 23)
        Typed.forget(); Typed.note("send-zbc", "0x" + key.uppercased(), short)
        XCTAssertEqual(Typed.withoutKeys("got: \(key)."), "got: <64 hex characters, not repeated: they may be a key>.")
        XCTAssertEqual(Typed.withoutKeys("got: 00\(key)ff"), "got: <68 hex characters, not repeated: they may be a key>")
        XCTAssertEqual(Typed.withoutKeys("hash \(other) and \(short)"), "hash \(other) and \(short)")
        Typed.note(String(repeating: "ef", count: 40))
        XCTAssertEqual(Typed.withoutKeys("part " + String(repeating: "ef", count: 32)), "part <64 hex characters, not repeated: they may be a key>")
        Typed.forget()
    }
}
