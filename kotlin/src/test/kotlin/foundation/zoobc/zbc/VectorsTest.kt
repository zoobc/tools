// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc

import foundation.zoobc.zbc.cli.Cli
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.booleanOrNull
import kotlinx.serialization.json.contentOrNull
import kotlinx.serialization.json.int
import kotlinx.serialization.json.jsonArray
import kotlinx.serialization.json.jsonObject
import kotlinx.serialization.json.jsonPrimitive
import kotlinx.serialization.json.long
import kotlinx.serialization.json.longOrNull
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.math.BigInteger
import java.nio.file.Files
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFails
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/** Every file in spec/vectors, through the library and in-process through the CLI. */
class VectorsTest {
    private val dir = File(System.getProperty("zbc.vectors") ?: "../spec/vectors")
    private fun load(name: String) = Json.parseToJsonElement(File(dir, name).readText()).jsonObject
    private fun s(o: JsonObject, k: String) = o[k]?.jsonPrimitive?.contentOrNull ?: ""
    private fun rows(o: JsonObject, k: String) = o[k]!!.jsonArray.map { it.jsonObject }
    private fun params(v: JsonObject) = v["params"]!!.jsonObject.mapValues { it.value.jsonPrimitive.content }
    private fun parsed(text: String) = Json.parseToJsonElement(text).jsonObject
    private fun hex(b: ByteArray) = Encoding.bytesToHex(b)
    private fun unhex(h: String) = Encoding.hexToBytes(h)
    private fun text(o: Any?) = JsonPrimitive(o.toString())
    private fun obj(vararg pairs: Pair<String, Any?>): JsonObject = JsonObject(pairs.associate { (k, v) ->
        k to when (v) { is JsonElement -> v; is String -> JsonPrimitive(v); is Number -> JsonPrimitive(v); is Boolean -> JsonPrimitive(v); else -> JsonNull } })

    /** A vector with a field this suite does not know proves nothing: it fails. */
    private fun known(what: String, o: JsonObject, vararg keys: String) = assertEquals(emptyList(), o.keys.filter { it !in keys }, "$what: a field this suite does not read")

    private val seed = "11".repeat(32)
    private val to = KeyPair.fromHex("22".repeat(32)).address
    private val ab = "ab".repeat(32)

    private fun io(stdin: String?, env: Map<String, String>, out: ByteArrayOutputStream = ByteArrayOutputStream(), err: ByteArrayOutputStream = ByteArrayOutputStream()) =
        Cli.Io(ByteArrayInputStream((stdin ?: "").toByteArray()), PrintStream(out, true, "UTF-8"), PrintStream(err, true, "UTF-8"), { env[it] }, false)

    private fun cli(args: List<String>, stdin: String? = null, env: Map<String, String> = emptyMap()): Triple<Int, String, String> {
        val out = ByteArrayOutputStream(); val err = ByteArrayOutputStream()
        val code = Cli.run(args, io(stdin, env, out, err))
        return Triple(code, out.toString("UTF-8"), err.toString("UTF-8"))
    }

    /** The parameters with the command's own options beside them, under their names with the two dashes, as the CLI passes them. */
    private fun paramsOf(v: JsonObject): Map<String, String> =
        params(v) + ((v["options"] as? JsonObject)?.map { (k, x) -> "--$k" to if (x.jsonPrimitive.booleanOrNull == true) "" else x.jsonPrimitive.content } ?: emptyList())

    /** What a vector adds to the command line: the rules of its description stated as on, --chain, the command's own options. */
    private fun optionArgs(v: JsonObject, def: TxDef): List<String> {
        val args = ArrayList<String>()
        for (rule in def.rules) { args.add("--rule"); args.add("$rule=on") }
        if (s(v, "chain").isNotEmpty()) { args.add("--chain"); args.add(s(v, "chain")) }
        (v["options"] as? JsonObject)?.forEach { (k, x) -> args.add("--$k"); if (x.jsonPrimitive.booleanOrNull != true) args.add(x.jsonPrimitive.content) }
        return args
    }

    private fun senderOf(v: JsonObject): KeyPair = s(v, "key").let { if (NodeKeys.isKeyText(it)) NodeKeyPair.fromText(it) else KeyPair.fromHex(it) }

    private fun envelope(v: JsonObject, body: ByteArray, given: ByteArray = ByteArray(0)): SignedTransaction {
        val def = Spec.command(s(v, "command"))!!
        val sender = senderOf(v)
        var recipient = given
        if (def.recipient == "required") recipient = Address.parseAccount(params(v)["recipient"]!!, s(v, "chain")).bytes
        else if (def.recipient.startsWith("from:")) recipient = Address.parseAccount(params(v)[def.recipient.substring(5)]!!).bytes
        var message = s(v, "message")
        (v["node_registry"] as? JsonObject)?.let {   // claim-node: the registered owner, and the notice when the signer is someone else
            val key = params(v)["node_privkey"]!!
            val node = if (NodeKeys.typedLayout(s(v, "command"), params(v))) NodeKeys.nodeArg(key).hash else KeyPair.fromHex(key).publicKey
            val notice = Custom.claimNotice(it, node, sender.accountBytes)
            recipient = notice.first; message = notice.second
        }
        val escrow = (v["escrow"] as? JsonObject)?.let { Escrow(s(it, "approver"), it["commission"]?.jsonPrimitive?.long ?: 0, it["timeout"]?.jsonPrimitive?.long ?: 0, s(it, "instruction")) }
        return Transaction.sign(v["type"]!!.jsonPrimitive.int, v["timestamp"]!!.jsonPrimitive.long, sender, recipient, v["fee"]!!.jsonPrimitive.long, body,
            SigningContext.of(s(v, "genesis")), escrow, message.toByteArray())
    }

    private fun checkSigned(v: JsonObject, signed: SignedTransaction) {
        val name = s(v, "name"); val e = v["expected"]!!.jsonObject
        assertEquals(s(e, "unsigned_bytes"), hex(signed.unsigned), name); assertEquals(s(e, "digest"), hex(signed.digest), name)
        assertEquals(s(e, "signature"), hex(signed.signature), name); assertEquals(s(e, "transaction_bytes"), hex(signed.bytes), name)
        assertEquals(s(e, "transaction_hash"), hex(signed.hash), name); assertEquals(e["payload"], signed.payload, "$name payload")
    }

    @Test fun keys() {
        val d = load("keys.json")
        for (x in rows(d, "seeds")) {
            val kp = KeyPair.fromHex(s(x, "seed"))
            assertEquals(s(x, "public_key"), hex(kp.publicKey)); assertEquals(s(x, "address"), kp.address); assertEquals(s(x, "node_address"), kp.nodeAddress)
        }
        for (w in rows(d, "wallets")) {
            assertTrue(Wallet.validateMnemonic(s(w, "mnemonic")))
            for (a in rows(w, "accounts")) {
                val (kp, path) = Wallet.account(s(w, "mnemonic"), a["index"]!!.jsonPrimitive.int, s(w, "passphrase"))
                assertEquals(listOf(s(a, "path"), s(a, "seed"), s(a, "address"), s(a, "node_address")), listOf(path, hex(kp.seed), kp.address, kp.nodeAddress))
            }
        }
    }

    @Test fun addresses() {
        var read = 0
        for (v in rows(load("addresses.json"), "vectors")) {
            val input = s(v, "input"); val chain = s(v, "chain")
            // `display` is the recipient the C++ zbc-send prints, a program the ports do not have: it is not compared
            known(input, v, "input", "chain", "valid", "account", "account_type", "address_bytes", "type_label", "display", "exit_code", "error_class")
            val pay = listOf("send-zbc", seed, input, "1", "--fee", "1", "--timestamp", "1", "--genesis", "v1", "--offline") + if (chain.isNotEmpty()) listOf("--chain", chain) else emptyList()
            val (rc, out, _) = cli(pay)
            if (v["valid"]!!.jsonPrimitive.booleanOrNull == true) {
                val p = Address.parse(input, chain)
                assertEquals(listOf(s(v, "account_type"), s(v, "address_bytes"), s(v, "type_label")), listOf(p.type.toString(), hex(p.bytes), p.typeName), input)
                if (v["account"]?.jsonPrimitive?.booleanOrNull == false) {   // a node's own account: read, and refused wherever an account is asked
                    assertFailsWith<NodeAccountError>(input) { Address.parseAccount(input, chain) }
                    assertEquals(2 to "usage", rc to s(parsed(out), "error_class"), input)
                } else {
                    assertEquals(hex(p.bytes), hex(Address.parseAccount(input, chain).bytes), input)
                    assertEquals(listOf("0", s(v, "address_bytes"), s(v, "type_label")), listOf(rc.toString(), s(parsed(out), "recipient_account_address"), s(parsed(out), "recipient_type")), "$input: $out")
                }
            } else {
                assertFailsWith<IllegalArgumentException>(input) { Address.parse(input, chain) }
                assertEquals(v["exit_code"]!!.jsonPrimitive.int to s(v, "error_class"), rc to s(parsed(out), "error_class"), "$input: $out")
            }
            read++
        }
        assertTrue(read > 0)
    }

    @Test fun messages() {
        val m = load("messages.json")
        val before = Message.V1_SUNSET - 1; val after = Message.V1_SUNSET
        val first = unhex(s(rows(m, "vectors")[0], "genesis_hash"))
        for (v in rows(m, "vectors")) {
            val msg = unhex(s(v, "message_hex")); val g = unhex(s(v, "genesis_hash")); val sig = unhex(s(v, "signature"))
            val sm = Message.sign(KeyPair.fromHex(s(v, "seed")), msg, g)
            assertEquals(listOf("ZBC-MSG-v2", s(v, "genesis_hash"), s(v, "address"), s(v, "public_key"), s(v, "digest"), s(v, "signature")),
                listOf(sm.scheme, sm.genesisHash, sm.address, sm.publicKey, sm.digest, sm.signature))
            val r = Message.check(s(v, "address"), msg, sig, g)
            assertTrue(r.valid); assertEquals("ZBC-MSG-v2", r.scheme)
            assertTrue(Message.verify(s(v, "address"), msg, sig, g, after), "v2 has no sunset")
            assertFalse(Message.verify(s(v, "address"), msg, sig, null), "v2 never verifies without the genesis")
        }
        for (v in rows(m, "legacy_v1")) {
            val msg = unhex(s(v, "message_hex")); val sig = unhex(s(v, "signature"))
            assertEquals(s(v, "digest"), hex(Message.digestV1(msg)))
            assertEquals("ZBC-MSG-v1 (accepted until 2026-12-01)", Message.check(s(v, "address"), msg, sig, null, before).also { assertTrue(it.valid) }.scheme)
            assertTrue(Message.verify(s(v, "address"), msg, sig, first, before), "v1 still passes with a genesis")
            assertFalse(Message.verify(s(v, "address"), msg, sig, null, after), "v1 is refused after the sunset")
        }
        for (n in rows(m, "invalid")) {
            val sig = if (Encoding.isHex(s(n, "signature"))) unhex(s(n, "signature")) else ByteArray(0)
            val g = s(n, "genesis_hash").let { if (Encoding.isHex(it, 64)) unhex(it) else null }
            assertFalse(Message.verify(s(n, "address"), s(n, "message").toByteArray(), sig, g), s(n, "case"))
        }
    }

    @Test fun coreTransactions() {
        for (v in rows(load("transactions.json"), "vectors")) {
            val p = params(v)
            val body = if (s(v, "command") == "send-zbc") Transaction.sendZbcBody(p["amount"]!!.toLong()) else Transaction.approvalEscrowBody(p["approval"]!!.toInt(), unhex(p["transaction_hash"]!!))
            assertEquals(s(v["expected"]!!.jsonObject, "body"), hex(body), s(v, "name"))
            checkSigned(v, envelope(v, body))
        }
    }

    @Test fun allTransactionTypes() {
        var checked = 0
        for (v in rows(load("transactions-all.json"), "vectors") + rows(load("node-keys.json"), "transactions")) {
            val name = s(v, "name")
            known(name, v, "name", "command", "type", "key", "params", "options", "chain", "message", "escrow", "fee", "timestamp", "genesis", "reference_block", "node_registry", "files", "expected")
            known("$name, expected", v["expected"]!!.jsonObject, "body", "unsigned_bytes", "digest", "signature", "transaction_bytes", "transaction_hash", "payload", "signing_version")
            val def = Spec.command(s(v, "command")) ?: throw AssertionError("$name: no such command")
            assertEquals(emptyList(), paramsOf(v).keys.filter { k -> def.params.none { it.name == k } && k.removePrefix("--") !in def.options }, "$name: a parameter the command does not have")
            val sender = senderOf(v); val ctx = SigningContext.of(s(v, "genesis")); val timestamp = v["timestamp"]!!.jsonPrimitive.long
            v["expected"]!!.jsonObject["signing_version"]?.let { assertEquals(it.jsonPrimitive.int, ctx.version, "$name: signing_version") }
            var recipient = ByteArray(0)
            val body: ByteArray
            if (def.custom in Commands.CUSTOM) {
                val built = Commands.build(def, paramsOf(v), sender, ctx, s(v, "chain"), messageBytes = s(v, "message").toByteArray().size)
                assertEquals(v["type"]!!.jsonPrimitive.int, built.type, name)
                body = built.body; recipient = built.recipient
            } else if (def.custom == "multisig" || def.custom == "settle") body = Custom.body(Custom.Input(def, paramsOf(v), sender, ctx, timestamp)).first
            else {
                val block = (v["reference_block"] as? JsonObject)?.let { Custom.ReferenceBlock(unhex(s(it, "block_hash")), it["height"]!!.jsonPrimitive.int) }
                val files = (v["files"] as? JsonObject)?.mapValues { unhex(it.value.jsonPrimitive.content) } ?: emptyMap()
                val context = Body.Context(sender, files)
                Custom.computeFields(Custom.Input(def, paramsOf(v), sender, ctx, timestamp, block), context)
                body = Body.build(def, params(v), context)
            }
            assertEquals(s(v["expected"]!!.jsonObject, "body"), hex(body), name)
            checked++
            // kept as committed (bare node keys, which the tools no longer build): its notice has the wording of the tools before
            // 0.7.2, so its body is compared and its envelope is not. node-keys.json has the claim with the notice of today.
            if (name == "claim-node/other-claimer") continue
            checkSigned(v, envelope(v, body, recipient))
        }
        assertTrue(checked > 100, "$checked vectors")
    }

    @Test fun everyCommandHasAVector() {
        val have = HashSet<String>()
        for (v in rows(load("transactions-all.json"), "vectors") + rows(load("node-keys.json"), "transactions")) have.add(s(v, "command"))
        for (c in rows(load("commands.json"), "vectors")) if (c["expected"]!!.jsonObject["exit_code"]!!.jsonPrimitive.int == 0) have.add(c["args"]!!.jsonArray[0].jsonPrimitive.content)
        have.add("voucher-create")   // its keys are random: check-commands-cli.py
        assertEquals(86, Spec.commands.size); assertEquals(10, Spec.helpers.size)
        val listed = cli(listOf("list")).second.lines().filter { it.startsWith("  ") && !it.startsWith("  Default") && !it.startsWith("  echo") }.map { it.trim().substringBefore(' ') }
        assertEquals((Spec.commands.map { it.command } + Spec.helpers.keys + listOf("sign-message", "verify-message", "decrypt-message")).sorted(), listed.sorted())
        assertEquals(99, listed.size)
        assertEquals(emptyList(), Spec.commands.map { it.command }.filter { it !in have })
        assertEquals(emptyList(), Spec.helpers.keys.filter { it !in have })
    }

    /** The table is read from the spec at run time: a key, an encoding, a kind or a label this port does not know must not pass unseen. */
    @Test fun theTableHoldsNothingThisPortDoesNotKnow() {
        val encodings = setOf("address", "address32", "address8", "address_list", "address_list8", "bytes32", "custom", "hex", "hex16", "key32", "literal", "pubkey_of_key", "sender_address",
            "split_list8", "str16", "str32", "str8", "u16le", "u32le", "u64le", "u8")
        val kinds = setOf("address", "address_list", "file", "hex32", "hexbytes", "int64", "key", "privkey", "split_list", "string", "uint32", "uint64", "uint8", "voucher")
        val custom = Commands.CUSTOM + listOf("batch", "voucher_create", "voucher_claim", "multisig", "settle", "store_file", "escrow_request", "proof_of_ownership", "key_proof", "voter_signature", "gateway_signature")
        val options = setOf("message", "encrypt", "chain", "escrow", "allow", "private", "holder", "request", "qr-file", "create-tx-id", "test", "node")
        val folder = File(dir.parentFile, "transactions")
        val index = Json.parseToJsonElement(File(folder, "index.json").readText()).jsonObject
        assertEquals(86, index["transactions"]!!.jsonArray.size)
        for (row in index["transactions"]!!.jsonArray) {
            val command = s(row.jsonObject, "command")
            val d = Json.parseToJsonElement(File(folder, "$command.json").readText()).jsonObject
            known(command, d, "license", "name", "type", "command", "binary", "description", "sender_key", "recipient", "options", "needs_node", "custom", "params", "body", "example", "notes", "rules", "vector")
            val def = Spec.command(command) ?: throw AssertionError("$command is not in the table")
            assertEquals(listOf(s(d, "type"), d["params"]!!.jsonArray.size.toString(), d["body"]!!.jsonArray.size.toString(), (d["rules"] as? JsonArray)?.size?.toString() ?: "0"),
                listOf(def.type.toString(), def.params.size.toString(), def.body.size.toString(), def.rules.size.toString()), command)
            assertTrue(def.recipient == "none" || def.recipient == "required" || (def.recipient.startsWith("from:") && def.params.any { it.name == def.recipient.substring(5) }), "$command: recipient ${def.recipient}")
            assertTrue(def.custom == null || def.custom in custom, "$command: custom ${def.custom}")
            assertEquals(emptyList(), def.options.filter { it !in options }, command)
            for ((p, q) in rows(d, "params").zip(def.params)) assertEquals(listOf("min", "max", "min_bytes", "max_bytes", "not_zero", "zbc_only").map { p[it]?.jsonPrimitive?.content },
                listOf(q.min, q.max, q.min_bytes, q.max_bytes, q.not_zero.takeIf { it }, q.zbc_only.takeIf { it }).map { it?.toString() }, "$command ${q.name}: its bounds")
            for (p in rows(d, "params")) { known("$command ${s(p, "name")}", p, "name", "kind", "required", "default", "help", "min", "max", "list", "env", "min_bytes", "max_bytes", "not_zero", "zbc_only"); assertTrue(s(p, "kind") in kinds, "$command: kind ${s(p, "kind")}") }
            for (f in rows(d, "body")) { known("$command ${s(f, "name")}", f, "name", "encoding", "from", "size", "value", "when", "computed"); assertTrue(s(f, "encoding") in encodings, "$command: encoding ${s(f, "encoding")}") }
            assertTrue(def.params.any { it.name == def.sender_key }, "$command: sender_key")
        }
        val helpers = Json.parseToJsonElement(File(dir.parentFile, "helpers.json").readText()).jsonObject
        for (h in rows(helpers, "helpers")) {
            known(s(h, "command"), h, "command", "description", "params", "options", "section")
            for (p in rows(h, "params")) { known("${s(h, "command")} ${s(p, "name")}", p, "name", "kind", "required", "default", "help", "env"); assertTrue(s(p, "kind") in kinds) }
            assertEquals(emptyList(), h["options"]!!.jsonArray.map { it.jsonPrimitive.content }.filter { it !in options }, s(h, "command"))
            assertTrue(Spec.helper(s(h, "command")) != null)
        }
    }

    @Test fun nodeKeys() {
        val d = load("node-keys.json"); val c = d["context"]!!.jsonObject
        fun h(o: JsonObject, k: String) = unhex(s(o, k))
        fun eq(want: String, got: ByteArray, what: String) { assertTrue(want.isNotEmpty(), what); assertEquals(want, hex(got), what) }
        val owner = h(c, "owner_account"); val block = Custom.ReferenceBlock(h(c, "block_hash"), s(c, "block_height").toInt()); val locked = s(c, "locked_balance").toLong()
        eq(s(c, "proof_message"), NodeKeys.ownershipMessage(owner, block), "ownership message")
        val keys = rows(d, "keys")
        for (k in keys) {
            val key = NodeKey(h(k, "typed_key"))
            assertEquals(listOf(s(k, "type"), s(k, "name"), s(k, "node_id")), listOf(key.type.toString(), key.name, key.id.toString()))
            eq(s(k, "key"), key.key, "key"); eq(s(k, "typed_key"), key.typed, "typed key"); eq(s(k, "key_hash"), key.hash, "key hash"); eq(s(k, "node_account"), key.accountBytes, "node account")
        }
        for ((k, other) in listOf(keys[0] to keys[1], keys[1] to keys[0])) {
            val key = NodeKey(h(k, "typed_key")); val proof = h(k, "proof_of_ownership"); val b = k["bodies"]!!.jsonObject
            eq(s(b, "registration"), NodeKeys.registerBody(key, owner, locked, proof), "registration")
            eq(s(b, "update_stake"), NodeKeys.updateBody(key.hash, locked, proof), "update, stake")
            eq(s(b, "update_key_change"), NodeKeys.updateBody(key.hash, locked, h(other, "proof_of_ownership"), NodeKey(h(other, "typed_key"))), "update, key change")
            eq(s(b, "removal"), NodeKeys.removeBody(key.hash), "removal"); eq(s(b, "claim"), NodeKeys.claimBody(key.hash, proof), "claim")
        }
        val node = NodeKeyPair.fromText(s(keys[0], "secret_text"))
        eq(s(keys[0], "typed_key"), node.nodeKey.typed, "the pair's typed key")
        eq(s(keys[0], "proof_of_ownership"), NodeKeys.proofOfOwnership(owner, node, block), "proof")
        eq(s(keys[0], "duty_signature"), node.signDigest(h(c, "duty_digest")), "duty signature")
        val sig = d["signature"]!!.jsonObject
        eq(s(sig, "typed_signature"), NodeKeys.sign(s(sig, "domain"), h(sig, "message"), NodeKeyPair.fromText(s(sig, "secret_text"))), "typed signature")
        val invalid = d["invalid"]!!.jsonObject
        for (n in rows(invalid, "typed_keys")) assertFailsWith<IllegalArgumentException>(s(n, "case")) { NodeKey(h(n, "typed_key")) }
        for (n in rows(invalid, "secret_texts")) assertFailsWith<IllegalArgumentException>(s(n, "case")) { NodeKeyPair.fromText(s(n, "text")) }
    }

    @Test fun proofLines() {
        val d = load("node-keys.json")
        for (g in rows(d, "proof_lines")) {
            val p = NodeProof.read(s(g, "line"))
            assertEquals(listOf(s(g, "typed_key"), s(g, "message"), s(g, "signature"), s(g, "block_height")), listOf(hex(p.key.typed), hex(p.message), hex(p.signature), p.blockHeight.toString()), s(g, "case"))
            assertEquals(s(g, "line"), NodeProof.write(p.key, p.proof), s(g, "case"))
            assertEquals(hex(p.proof), hex(NodeProof.read("  " + s(g, "line") + "\n").proof), s(g, "case"))
        }
        for (n in rows(d["invalid"]!!.jsonObject, "proof_lines")) assertFailsWith<IllegalArgumentException>(s(n, "case")) { NodeProof.read(s(n, "line")) }
        val checks = rows(d, "proof_checks")
        assertEquals(17, checks.size)
        for (c in checks) {
            known(s(c, "case"), c, "case", "line", "account", "tip_height", "exit_code", "proof_verified")
            val proof = NodeProof.read(s(c, "line"))
            val code = try { proof.check(unhex(s(c, "account")), c["tip_height"]?.jsonPrimitive?.longOrNull); 0 } catch (e: ToolError) { e.code }
            assertEquals(c["exit_code"]!!.jsonPrimitive.int, code, s(c, "case"))
            if (code == 0) assertEquals(c["proof_verified"]!!.jsonPrimitive.booleanOrNull, proof.verifiedHere, s(c, "case"))
        }
        // a public key or an R of small order: refused, whatever the equation says (S = 0 and R = the identity fit the identity key)
        val listed = d["small_order_points"]!!.jsonArray.map { it.jsonPrimitive.content }
        assertEquals(listed.sorted(), Ed25519.SMALL_ORDER.map { hex(it) }.sorted())
        val one = unhex(listed[0])
        assertFalse(Ed25519.verify("any message".toByteArray(), one + ByteArray(32), one))
    }

    /**
     * signing.md 1a: the comparison leaves the top bit of the last byte out, so the list has ten encodings, two of them with
     * x = 0 and the sign bit set. A forged signature (R of small order, S = 0) under each is refused for two messages.
     */
    @Test fun aPointOfSmallOrderIsRefusedWhateverItsSignBit() {
        val listed = load("node-keys.json")["small_order_points"]!!.jsonArray.map { it.jsonPrimitive.content }
        val ten = listed.flatMap { p -> listOf(0, 0x80).map { bit -> unhex(p).also { it[31] = ((it[31].toInt() and 0x7f) or bit).toByte() }.let(::hex) } }.toSortedSet().toList()
        assertEquals(10, ten.size)
        assertEquals(listed.sorted(), ten)
        assertTrue("01" + "00".repeat(30) + "80" in ten); assertTrue("ec" + "ff".repeat(31) in ten)
        var forgeries = 0
        val taken = ArrayList<String>()
        for (key in ten) for (r in ten) for (message in listOf("pay me everything", "pay me nothing")) {
            forgeries++
            if (Ed25519.verify(message.toByteArray(), unhex(r) + ByteArray(32), unhex(key))) taken.add("$key $r $message")
        }
        assertEquals(200, forgeries); assertEquals(emptyList(), taken)
        // a good key: an R of small order under it is refused too, and x = 0 with the sign bit set is no point at all
        val good = KeyPair.fromHex(seed).publicKey
        for (r in ten) assertFalse(Ed25519.verify("pay me everything".toByteArray(), unhex(r) + ByteArray(32), good), r)
        for (h in listOf("01" + "00".repeat(30) + "80", "ec" + "ff".repeat(31))) assertFailsWith<IllegalArgumentException>(h) { Ed25519.decodePoint(unhex(h)) }
    }

    @Test fun keyProofs() {
        val proofs = rows(load("node-keys.json"), "key_proofs")
        assertEquals(2, proofs.size)
        for (k in proofs) {
            val def = Spec.command(s(k, "command"))!!; val tag = Custom.REGISTRY_KEY_PROOF[def.command]!!.second
            val message = Custom.registryKeyProofMessage(tag, unhex(s(k, "genesis")), unhex(s(k, "sender_account")), unhex(s(k, "body_without_proof")))
            assertEquals(listOf(s(k, "tag"), s(k, "message")), listOf(tag, hex(message)))
            assertEquals(s(k, "key_proof"), hex(KeyPair.fromHex(s(k, "registered_seed")).sign(message)))
            assertEquals("key_proof", def.body.last().name)
        }
    }

    /** The README's library line: what [Client.nodeInfo] gives is what [NodeKeys.typedNodeKeys] takes, as it was before 0.7.2. */
    @Test fun theLayoutIsReadFromWhatTheClientGives() {
        StandIn { r ->
            val prefix = r.path.split("/")[1]
            when (r.path.substringAfter("/$prefix")) {
                "/api/v1/node/info" -> StandIn.Answer(200, when (prefix) { "typed" -> "{\"node_key_type\": \"ed25519\"}"; "list" -> "[1]"; "text" -> "\"node_key_type\""; else -> "{}" })
                "/api/v1/blockchain/fee-params" -> if (prefix == "silent") StandIn.Answer(404, "{}") else StandIn.Answer(200, if (prefix == "params") "{\"node_key_change_delay_blocks\": 5}" else "{}")
                else -> StandIn.Answer(404, "{}")
            }
        }.use { node ->
            fun layout(prefix: String): Boolean? { val client = Client(node.url + "/" + prefix); return NodeKeys.typedNodeKeys(client.nodeInfo(), client.feeParams()) }
            assertEquals(listOf(true, true, false, null, null, null), listOf("typed", "params", "bare", "list", "text", "silent").map { layout(it) })
            // a node/info that is no object is no answer of a node: not known, never "typed" for the word in it, never "bare" by the other reply
            assertEquals(listOf<Boolean?>(null, null, null), listOf(JsonPrimitive("node_key_type"), JsonArray(listOf(JsonPrimitive("node_key_type"))), JsonNull).map { NodeKeys.typedNodeKeys(it, obj()) })
        }
    }

    @Test fun chainLayout() {
        val d = load("node-keys.json")
        for (c in rows(d, "chain_info")) assertEquals(c["typed_node_keys"]!!.jsonPrimitive.booleanOrNull, NodeKeys.typedNodeKeys(c["info"]!!.jsonObject, c["fee_params"]), s(c, "case"))
        for (c in rows(d, "layout_cases")) {
            assertEquals(c["node_command"]!!.jsonPrimitive.booleanOrNull, NodeKeys.isNodeCommand(s(c, "command")), s(c, "case"))
            val code = try { NodeKeys.checkLayout(Spec.command(s(c, "command"))!!, params(c), c["typed_node_keys"]!!.jsonPrimitive.booleanOrNull); 0 } catch (e: ToolError) { e.code }
            assertEquals(if (c["refused"]!!.jsonPrimitive.booleanOrNull == true) 2 else 0, code, s(c, "case"))
        }
    }

    private val nodeWords = Regex("a node's (name|own account)")

    @Test fun aNodeNameIsNoAccount() {
        val d = load("node-keys.json")
        fun refused(case: String, block: () -> Unit) {
            val e = assertFails(case, block)
            assertTrue(e is IllegalArgumentException || e is ToolError, "$case: $e"); assertTrue(nodeWords.containsMatchIn(e.message ?: ""), "$case: ${e.message}")
        }
        for (c in rows(d, "account_texts")) {
            val case = s(c, "case"); val text = s(c, "text"); val chain = s(c, "chain")
            if (c["account"]!!.jsonPrimitive.booleanOrNull == true) {
                val a = Address.parseAccount(text, chain); val b = Address.parse(text, chain)
                assertEquals(listOf(b.type.toString(), hex(b.bytes), b.display), listOf(a.type.toString(), hex(a.bytes), a.display), case); continue
            }
            val e = assertFailsWith<IllegalArgumentException>(case) { Address.parseAccount(text, chain) }
            assertTrue(nodeWords.containsMatchIn(e.message ?: ""), case)
            refused("$case, approver") { Escrow(text, 0, 1).toBytes() }
            refused("$case, approver in the payload") { Escrow(text, 0, 1).toPayload() }
        }
        val sender = KeyPair.fromHex(seed); val ctx = SigningContext.of(s(rows(d, "transactions")[0], "genesis"))
        for (c in rows(d, "account_params")) {
            val case = s(c, "case"); val def = Spec.command(s(c, "command"))!!; val p = params(c)
            val e = assertFailsWith<ToolError>(case) { Body.validateParam(def.params.first { it.name == s(c, "param") }, p[s(c, "param")]!!) }
            assertTrue(nodeWords.containsMatchIn(e.text), "$case: ${e.text}")
            refused("$case, body") { if (def.custom == "multisig" || def.custom == "settle") Custom.body(Custom.Input(def, p, sender, ctx, 1)) else Body.build(def, p, Body.Context(sender)) }
        }
    }

    /** The unsigned bytes of a submitted payload (signing.md 2), and so the hash a node answers with. */
    private fun hashOf(p: JsonObject): String {
        val escrow = (p["escrow"] as? JsonObject)?.let {
            Escrow("", it["commission"]!!.jsonPrimitive.long, it["timeout"]!!.jsonPrimitive.long, s(it, "instruction"), unhex(s(it, "approver_address")), s(it, "escrow_request_id").ifEmpty { "0" }.toLong()) }
        val unsigned = Transaction.unsignedBytes(p["transaction_type"]!!.jsonPrimitive.int, p["timestamp"]!!.jsonPrimitive.long, unhex(s(p, "sender_account_address")),
            unhex(s(p, "recipient_account_address")), p["fee"]!!.jsonPrimitive.long, unhex(s(p, "transaction_body_bytes")), escrow, unhex(s(p, "message_hex")), p["version"]!!.jsonPrimitive.int)
        return hex(Transaction.hash(unsigned, unhex(s(p, "signature"))))
    }

    private fun oneWay(route: String): String = if ('?' !in route) route else route.substringBefore('?') + "?" + route.substringAfter('?').split("&").sorted().joinToString("&")

    @Test fun aPriceAboveTheCeilingInTheMiddleOfABatch() {
        fun ask(body: Int, actions: Int) = oneWay("GET /api/v1/blockchain/estimate-fee?type=257&body_length=$body&message_length=0&actions=$actions")
        // 25 lines at the ceiling are sent; the 6 lines after them (2 + 6 * 45 bytes) cost more than the ceiling
        val prices = mapOf(ask(1127, 25) to 500000000L, ask(272, 6) to 500000001L)
        val posted = java.util.Collections.synchronizedList(ArrayList<JsonObject>())
        val folder = Files.createTempDirectory("zbc-batch").toFile()
        StandIn { r ->
            if (r.method == "POST" && r.path == "/api/v1/transactions") {
                val payload = parsed(String(r.body)); posted.add(payload)
                StandIn.Answer(200, obj("status" to "staging", "transaction_hash" to hashOf(payload)).toString())
            } else prices[oneWay("${r.method} ${r.path}")]?.let { StandIn.Answer(200, obj("minimum_fee" to it).toString()) } ?: StandIn.Answer(404, "{\"error\": \"not found\"}")
        }.use { node ->
            val file = File(folder, "p").also { it.writeText("$to,1\n".repeat(31)) }
            val (rc, out, _) = cli(listOf("send-zbc-batch", seed, file.path, "--genesis", ab, "--api", node.url))
            val j = parsed(out); val rowsOut = rows(j, "transactions")
            assertEquals(listOf("2", "25", "submitted,not sent"), listOf(rc.toString(), s(j, "lines_sent"), rowsOut.joinToString(",") { s(it, "status") }), out)
            assertEquals(listOf("500000000"), posted.map { s(it, "fee") })
            assertEquals(hashOf(posted[0]), s(rowsOut[0], "transaction_hash"))
            assertTrue("of 272 bytes, above the 5 ZBC" in s(rowsOut[1], "error"), out)
        }
        folder.deleteRecursively()
    }

    /**
     * The fee of allowance-reply and of voucher-claim is the node's own figure. It is signed as it is named or not at all: a number
     * that fits no signed 64 bits is never cut to one that does (2^64 + 5 is no fee of 5), and an absent one is no fee of 0.
     */
    @Test fun aFeeTheNodeNamesIsSignedAsNamedOrNotAtAll() {
        val key = hex(KeyPair.fromHex(seed).publicKey)
        val giver = "00000000" + hex(KeyPair.fromHex("22".repeat(32)).publicKey)
        var named = ""   // the member as the node writes it, with its comma; "" = absent
        val posted = java.util.Collections.synchronizedList(ArrayList<JsonObject>())
        StandIn { r ->
            val route = r.path.substringBefore('?')
            if (r.method == "POST" && route == "/api/v1/transactions") {
                val payload = parsed(String(r.body)); posted.add(payload)
                StandIn.Answer(200, obj("status" to "staging", "transaction_hash" to hashOf(payload)).toString())
            } else if (route == "/api/v1/allowances/42")
                StandIn.Answer(200, "{\"giver\": \"$giver\", \"can_reply\": true, \"left\": 90000000, \"replies_left\": 2${named.replace("FIELD", "reply_minimum_fee")}}")
            else if (route == "/api/v1/vouchers/$key")
                StandIn.Answer(200, "{\"vouchers\": [{\"create_tx_id\": \"-5\", \"claim_key\": \"$key\", \"amount\": 10000000, \"status\": \"open\", \"blocks_left\": 100, " +
                    "\"claimable\": true, \"claim_yield\": 9000000${named.replace("FIELD", "claim_declare_fee")}}]}")
            else StandIn.Answer(404, "{\"error\": \"not found\"}")
        }.use { node ->
            val end = listOf("--genesis", ab, "--timestamp", "1700000000", "--api", node.url)
            val about = mapOf("reply_minimum_fee" to "allowance", "claim_declare_fee" to "voucher")
            val commands = listOf(Triple("reply_minimum_fee", listOf("allowance-reply", seed, "42") + end, emptyMap()),
                Triple("claim_declare_fee", listOf("voucher-claim", "@env", to) + end, mapOf("ZBC_VOUCHER" to "ZBCV1:ABABABAB:$seed")))
            for ((field, args, env) in commands) {
                // 2^63, 2^64 + 5 (cut to 64 bits: 5), 2^64 - 1 (as a signed number: -1), and what is no whole number from 0 up
                for (bad in listOf("9223372036854775808", "18446744073709551621", "18446744073709551615", "-1", "2.5", "1e3", "\"5\"", "true", "null", "")) {
                    named = if (bad.isEmpty()) "" else ", \"FIELD\": $bad"
                    posted.clear()
                    val (rc, out, _) = cli(args, null, env)
                    val j = parsed(out)
                    assertEquals(listOf("1", "false", "0"), listOf(rc.toString(), s(j, "success"), posted.size.toString()), "$field $bad: $out")
                    assertEquals("the node's answer about the ${about[field]} is not the expected JSON", s(j, "error"))
                    assertFalse("transaction_hash" in j || "signature" in out, out)
                    // a fee that was typed stands, whatever the node names
                    val (rc2, out2, _) = cli(args + listOf("--fee", "7"), null, env)
                    assertEquals(listOf("0", "7"), listOf(rc2.toString(), posted.joinToString(",") { s(it, "fee") }), "$field $bad, a fee given: $out2")
                }
                for (good in listOf("0", "2500000", "9223372036854775807")) {
                    named = ", \"FIELD\": $good"
                    posted.clear()
                    val (rc, out, _) = cli(args, null, env)
                    assertEquals(listOf("0", good, good), listOf(rc.toString(), posted.joinToString(",") { s(it, "fee") }, s(parsed(out), "fee")), "$field $good: $out")
                }
            }
        }
    }

    @Test fun thePriceBySizeLeavesTheChainsOwnFigures() {
        val run = io(null, emptyMap())
        val o = Cli.parseArgs(listOf("--offline", "--genesis", ab), run).second
        fun ask(fee: Long) = Cli.feeOfSize(1, o, Client("http://127.0.0.1:9"), KeyPair.fromHex(seed), ByteArray(300) { 'x'.code.toByte() }, ByteArray(0), 0, null, fee, 0, run)
        assertEquals(listOf(0L, 7L), listOf(ask(0), ask(7)))   // a duty's 0 stays; offline the default stays
    }

    @Test fun theNewNodeKeyIsNamed() {
        val words = "ZBC_NEW_NODE_KEY is set, but the command names no new key: give @env to change the node's key, or unset the variable to change the stake only"
        val t = rows(load("node-keys.json"), "transactions").first { s(it, "command") == "update-node" && (params(it)["new_node_privkey"] ?: "").startsWith("ZBCNODE1:") }
        val p = params(t)
        fun args(vararg new: String) = listOf("update-node", s(t, "key"), p["node_privkey"]!!, p["locked_balance"]!!) + new + listOf("--fee", s(t, "fee"), "--timestamp", s(t, "timestamp"),
            "--genesis", s(t, "genesis"), "--offline")
        val env = mapOf("ZBC_NEW_NODE_KEY" to p["new_node_privkey"]!!)
        for (a in listOf(args(), args(""))) {
            val (rc, out, _) = cli(a, env = env)
            assertEquals(listOf("2", words), listOf(rc.toString(), s(parsed(out), "error")))
        }
        val (rc, out, _) = cli(args("@env"), env = env)   // named: the key change of the vector
        assertEquals(listOf("0", s(t["expected"]!!.jsonObject, "transaction_hash")), listOf(rc.toString(), s(parsed(out), "transaction_hash")))
        val v = HashMap<String, String>()
        // a required key still reads its variable when its place is empty
        Cli.readSecrets(listOf(ParamDef("node_privkey", "privkey", true, null, "", env = "ZBC_NODE_KEY")), v, io(null, mapOf("ZBC_NODE_KEY" to "ed25519:" + "22".repeat(32))))
        assertEquals("ed25519:" + "22".repeat(32), v["node_privkey"])
    }

    @Test fun aNodeAccountReceivesAndApprovesNothing() {
        val sender = KeyPair.fromHex(seed); val ctx = SigningContext.of(ab); val other = KeyPair.fromHex("22".repeat(32)).accountBytes
        val node = byteArrayOf(0x11, 0, 0, 0) + ByteArray(32) { 1 }
        assertEquals("a node's own account (type 17) receives nothing: name its owner's account",
            assertFailsWith<IllegalArgumentException> { Transaction.sign(Transaction.SEND_ZBC, 1, sender, node, 1, Transaction.sendZbcBody(1), ctx) }.message)
        assertEquals("a node's own account (type 17) approves no escrow",
            assertFailsWith<IllegalArgumentException> { Transaction.sign(Transaction.SEND_ZBC, 1, sender, other, 1, Transaction.sendZbcBody(1), ctx, Escrow("", timeout = 1, approverBytes = node)) }.message)
        val name = NodeKeyPair.fromText("ed25519:" + "22".repeat(32)).address
        val e = assertFailsWith<ToolError> { Commands.readBatch("send-zbc-batch", "f", "# x\n$name,5\n".toByteArray()) }
        assertTrue("f line 2: a node's own account (type 17) receives nothing" in e.text, e.text)
    }

    @Test fun claimNoticeRefusals() {
        val v = rows(load("transactions-all.json"), "vectors").first { s(it, "name") == "claim-node/other-claimer" }
        val node = KeyPair.fromHex(params(v)["node_privkey"]!!).publicKey; val claimer = KeyPair.fromHex(s(v, "key")).accountBytes
        val noOwner = JsonObject(mapOf("nodes" to JsonArray(rows(v["node_registry"]!!.jsonObject, "nodes").map { JsonObject(it + ("account_address" to JsonPrimitive(""))) })))
        for ((registry, why) in listOf(JsonObject(mapOf("nodes" to JsonArray(emptyList()))) to "not in the node's registry", noOwner to "no owner account")) {
            val e = assertFails(why) { Custom.claimNotice(registry, node, claimer) }
            assertTrue(e.message!!.contains(why), e.message)
        }
    }

    @Test fun transactionId() { assertEquals(5427962248764179018L, Transaction.id(unhex("4ac2d11be8fe534bf2b2776fa7c1a3ece08e17f3b71e8d796545f5edde8b86fa"))) }

    private fun recorded() = rows(load("transactions.json"), "vectors") + rows(load("transactions-all.json"), "vectors") + rows(load("node-keys.json"), "transactions")

    /** Every vector but those of the three commands that ask a node for a block: scripts/check-commands-cli.py runs them. */
    @Test fun cliOfflineReproducesEveryVector() {
        var ran = 0; var withAFile = 0
        val folder = Files.createTempDirectory("zbc-vectors").toFile()
        try { for (v in recorded()) {
            val def = Spec.command(s(v, "command"))!!
            if (def.needs_node) continue
            val p = params(v) + ((v["files"] as? JsonObject)?.map { (name, content) ->
                name to File(folder, "${withAFile++}-$name").also { it.writeBytes(unhex(content.jsonPrimitive.content)) }.path } ?: emptyList())
            val args = arrayListOf(def.command, s(v, "key"))
            for (pd in def.params.drop(1)) { if (def.command == "liquid-payment" && pd.name == "token_id") continue; args.add(p[pd.name] ?: pd.default ?: "") }
            args.addAll(listOf("--fee", s(v, "fee"), "--timestamp", s(v, "timestamp"), "--genesis", s(v, "genesis"), "--offline") + optionArgs(v, def))
            if (s(v, "message").isNotEmpty()) args.addAll(listOf("--message", s(v, "message")))
            (v["escrow"] as? JsonObject)?.let { e ->
                args.addAll(listOf("--escrow-approver", s(e, "approver"), "--escrow-commission", s(e, "commission"), "--escrow-timeout", s(e, "timeout")))
                if (s(e, "instruction").isNotEmpty()) args.addAll(listOf("--escrow-instruction", s(e, "instruction")))
            }
            if (def.command == "liquid-payment" && (p["token_id"] ?: "0") != "0") args.addAll(listOf("--token", p["token_id"]!!))
            val (code, out, err) = cli(args)
            assertEquals(0, code, "${s(v, "name")}: $out$err")
            val j = parsed(out)
            assertEquals(v["expected"]!!.jsonObject["transaction_hash"], j["transaction_hash"], s(v, "name"))
            assertEquals(v["expected"]!!.jsonObject["payload"], j["payload"], s(v, "name"))
            ran++
        } } finally { folder.deleteRecursively() }
        assertTrue(ran > 80, "$ran vectors"); assertTrue(withAFile >= 2, "$withAFile with a file")
    }

    @Test fun cliExitCodes() {
        val cases = rows(load("cli.json"), "vectors"); val nodeCases = rows(load("node-keys.json"), "cli")
        assertEquals(listOf(164, 97), listOf(cases.size, nodeCases.size))
        for (c in cases + nodeCases) {
            val case = s(c, "case")
            known(case, c, "case", "args", "stdin", "env", "exit_code", "error_class", "success", "error_has", "output_has", "stderr", "output_excludes")
            val env = (c["env"] as? JsonObject)?.mapValues { it.value.jsonPrimitive.content } ?: emptyMap()
            val (code, out, err) = cli(c["args"]!!.jsonArray.map { it.jsonPrimitive.content }, c["stdin"]?.jsonPrimitive?.contentOrNull, env)
            assertEquals(c["exit_code"]!!.jsonPrimitive.int, code, "$case: $out$err")
            if (s(c, "error_class").isNotEmpty()) assertEquals(s(c, "error_class"), s(parsed(out), "error_class"), case)
            if (out.trimStart().startsWith("{")) c["success"]?.let { assertEquals(it, parsed(out)["success"], "$case: success") }
            (c["output_has"] as? JsonObject)?.forEach { (k, x) -> assertEquals(x, parsed(out)[k], "$case: $k") }
            c["error_has"]?.let { assertTrue(it.jsonPrimitive.content in s(parsed(out), "error"), "$case: ${s(parsed(out), "error")}") }
            c["stderr"]?.let { want ->
                val said = Regex("[^\n]*\n|[^\n]+$").findAll(err).map { it.value }.filterNot { it.startsWith("fee: ") && "assumed" in it }.joinToString("")
                assertEquals(want.jsonPrimitive.content, said, case)
            }
            for (secret in (c["output_excludes"] as? JsonArray)?.map { it.jsonPrimitive.content } ?: emptyList()) assertFalse(secret in out + err, "$case: a private key is in the output")
        }
    }

    /**
     * cli-contract.md 4: a key in the place of every argument of every recorded command, as an argument and inside --json-input, as
     * typed and in capitals with 0x. Whatever the tool then says, it does not say the key.
     */
    @Test fun noRefusalRepeatsATypedKey() {
        val key = "3a7c".repeat(16)   // no key of the vectors
        var runs = 0; var refusals = 0
        for (v in recorded()) {
            val def = Spec.command(s(v, "command"))!!
            if (def.needs_node || def.params.any { it.kind == "file" }) continue
            val p = params(v)
            val names = def.params.drop(1).map { it.name }
            val args = listOf(def.command, s(v, "key")) + def.params.drop(1).map { p[it.name] ?: it.default ?: "" } +
                listOf("--fee", s(v, "fee"), "--timestamp", s(v, "timestamp"), "--genesis", s(v, "genesis"), "--offline") + optionArgs(v, def)
            for (i in 2 until args.size) {
                if (args[i] == "--offline" || args[i] == "--genesis" || args[i - 1] == "--genesis") continue   // a genesis hash of 64 hex is one, and chain_genesis names it
                for (typed in listOf(key, "0x" + key.uppercase())) {
                    val (rc, out, err) = cli(args.take(i) + typed + args.drop(i + 1))
                    runs++
                    if (rc != 0) { refusals++; assertFalse(key in (out + err).lowercase(), "${s(v, "name")}, argument $i") }
                }
            }
            val fields = LinkedHashMap<String, JsonElement>()
            (listOf(def.params[0].name) + names).zip(args.subList(1, 2 + names.size)).forEach { (k, x) -> fields[k] = JsonPrimitive(x) }
            fields["fee"] = JsonPrimitive(s(v, "fee")); fields["timestamp"] = v["timestamp"]!!
            for (k in fields.keys.drop(1)) {
                val (rc, out, err) = cli(listOf(def.command, "--json-input", "--genesis", s(v, "genesis"), "--offline") + optionArgs(v, def), JsonObject(fields + (k to JsonPrimitive(key))).toString())
                runs++
                if (rc != 0) { refusals++; assertFalse(key in (out + err).lowercase(), "${s(v, "name")}, field $k") }
            }
        }
        assertTrue(refusals > 500, "$refusals refusals of $runs runs")
        // the rule itself: what was typed, what holds it and what it holds; a hash nobody typed stays
        Typed.forget()
        Typed.note("send-zbc", "0x" + key.uppercase(), "ab".repeat(23))
        assertEquals("got: <64 hex characters, not repeated: they may be a key>.", Typed.without("got: $key."))
        assertEquals("got: <68 hex characters, not repeated: they may be a key>", Typed.without("got: 00${key}ff"))
        assertEquals("hash " + "cd".repeat(32) + " and " + "ab".repeat(23), Typed.without("hash " + "cd".repeat(32) + " and " + "ab".repeat(23)))
        Typed.note("ef".repeat(40))
        assertEquals("part <64 hex characters, not repeated: they may be a key>", Typed.without("part " + "ef".repeat(32)))
        Typed.forget()
    }

    /**
     * cli-contract.md 2: 48 or more hex characters as the host, with or without a scheme, 0x, a port or a path, are a key in the
     * wrong place. The URL is refused before anything is looked up, also with --offline, and the refusal does not repeat it.
     */
    @Test fun aUrlThatIsNothingButHexNamesNoMachine() {
        val key = "3a7c".repeat(16)
        for ((url, n) in listOf(key to 64, "http://$key:8080/api" to 64, "HTTPS://0X" + key.uppercase() to 66, key.take(48) to 48, "http://[${key.take(48)}]:80" to 48, "0x" + key.take(48) to 50)) {
            assertEquals("" to "the node URL is refused: it is nothing but $n hex characters, which names no machine. They are not repeated: they may be " +
                "a key given in the wrong place. Nothing was asked of it", Client.nodeUrl(url), url)
            assertTrue(Client.urlMayBeAKey(url), url)
            val e = assertFailsWith<ToolError>(url) { Client(url).nodeInfo() }
            assertEquals(2 to false, e.code to (key.take(40) in e.text.lowercase()), url)
        }
        // a host like another, or refused for another reason
        for (url in listOf(key.take(47), "0x" + key.take(47), "$key.example.org", "http://node-$key:8080", "ftp://$key", key + "g")) assertFalse(Client.urlMayBeAKey(url), url)
        assertEquals("http://" + key.take(47), Client.nodeUrl(key.take(47)).first)
        val pay = listOf("send-zbc", seed, to, "1", "--genesis", ab)
        for (args in listOf(listOf("--api", key), listOf("--api", key, "--offline"), listOf("1000", key), listOf("--api", "http://0x$key:8080/x", "--offline"))) {
            val (rc, out, err) = cli(pay + args)
            assertEquals(listOf("2", "usage", "false"), listOf(rc.toString(), s(parsed(out), "error_class"), (key in out + err).toString()), args.toString())
        }
        cli(pay + "--offline", env = mapOf("ZBC_API" to key)).let { (rc, out, err) -> assertEquals(2 to false, rc to (key in out + err)) }
        cli(listOf("send-zbc", "--json-input", "--genesis", ab, "--offline"), obj("sender_privkey" to seed, "recipient" to to, "amount" to "1", "api_url" to key).toString())
            .let { (rc, out, err) -> assertEquals(2 to false, rc to (key in out + err)) }
        assertEquals(0, cli(pay + listOf("--offline", "--api", "ftp://nowhere")).first)   // --offline: nothing else of the URL is looked at
        // the place of the hex test: after the scheme's and the characters', before the port's. A URL the tests before it refuse is
        // refused in their words when a node is asked, and is not looked at with --offline, a key in it or not
        assertTrue(Client.urlMayBeAKey("$key:99999"))
        for ((url, words) in listOf("ftp://$key" to "is neither http:// nor https://", "$key/a b" to "its path holds", "u@$key" to "its host part holds", "[$key" to "does not close it")) {
            assertTrue(words in Client.nodeUrl(url).second, url)
            assertFalse(Client.urlMayBeAKey(url), url)
            cli(pay + listOf("--api", url)).let { (rc, out, err) -> assertEquals(listOf("2", "true", "false"), listOf(rc.toString(), (words in s(parsed(out), "error")).toString(), (key in out + err).toString()), url) }
            cli(pay + listOf("--api", url, "--offline")).let { (rc, out, err) -> assertEquals(0 to false, rc to (key in out + err), url) }
        }
    }

    /**
     * api.md 3c: with no inner fee given and no price named, 10000000 is signed and standard error says that it is assumed, offline
     * too. The answer names inner_fee and inner_timestamp; a second signer who gives both again signs the same inner transaction.
     */
    @Test fun aMultisigNamesWhatTheSecondSignerGives() {
        val one = KeyPair.fromHex(seed).address
        val tail = listOf("--fee", "7000000", "--timestamp", "1700000123", "--genesis", ab, "--rule", "multisig_participant_tag=on", "--offline")
        val (rc, out, err) = cli(listOf("multisig", seed, "$one,$to", "2", "0", seed, to, "1000") + tail)
        val first = parsed(out)
        assertEquals(listOf("0", "10000000", "1700000123"), listOf(rc.toString(), s(first, "inner_fee"), s(first, "inner_timestamp")))
        assertEquals(JsonPrimitive(10000000), first["inner_fee"])
        assertEquals("inner fee: none was given and no node is asked (--offline), so 10000000 atomic units (0.1 ZBC) is assumed. This inner transaction can cost more: " +
            "ask a node GET /api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0 and give it as inner_fee.\n", err)
        val (rc2, out2, err2) = cli(listOf("multisig", "22".repeat(32), "$one,$to", "2", "0", "22".repeat(32), to, "1000", s(first, "inner_fee")) + tail)
        val second = parsed(out2)
        assertEquals(0 to "", rc2 to err2)
        for (k in listOf("inner_tx_hash", "inner_fee", "inner_timestamp", "participant_digest")) { assertTrue(k in first, k); assertEquals(first[k], second[k], k) }
        assertTrue(s(second, "transaction_hash") != s(first, "transaction_hash"))
    }

    /**
     * api.md 1: a whole number of 2 or more that fits 64 bits. A number that is 2 only when cut to 32 bits is no 2, none below 0 is
     * one, and one that fits no 64 bits is no whole number of a node.
     */
    @Test fun theSigningVersionIsReadAtItsFullWidth() {
        val two = BigInteger.TWO
        fun info(version: String) = JsonText.parse("{\"signing_version\": $version, \"genesis_hash\": \"$ab\"}")!!
        for (version in listOf(two, BigInteger.valueOf(3), two.pow(32) + BigInteger.ONE, two.pow(32) + two, two.pow(63), two.pow(64) - BigInteger.ONE))
            assertEquals(ab, hex(Client.chainOf(info(version.toString()), "http://127.0.0.1:9").genesisHash), version.toString())
        for (version in listOf("-1", (two - two.pow(32)).toString(), "0", "1", two.pow(64).toString(), two.pow(70).toString(), "2.0", "1e1", "2.5", "\"2\"", "true", "null", "[2]")) {
            val e = assertFailsWith<ToolError>(version) { Client.chainOf(info(version), "http://127.0.0.1:9") }
            assertEquals(3 to true, e.code to ("does not name a chain to sign for" in e.text), version)
            assertTrue(e is NoChainNamed, version)
        }
    }

    /**
     * cli-contract.md 2: ZBC_TIMEOUT is the default of --timeout when it is digits only and from 1 to 86400; anything else is not
     * used and is no error; what is typed wins, a typed 20 too.
     */
    @Test fun theTimeOutOfTheEnvironment() {
        for ((value, want) in listOf("1" to 1L, "86400" to 86400L, "007" to 7L, "abc" to 20L, "12abc" to 20L, "0" to 20L, "86401" to 20L, "-5" to 20L, " 5" to 20L, "+5" to 20L, "+1" to 20L,
            "5\n" to 20L, "" to 20L, "\u0665" to 20L, "99999999999999999999999999" to 20L)) {
            val run = io(null, mapOf("ZBC_TIMEOUT" to value))
            assertEquals(want, Cli.parseArgs(emptyList(), run).second.timeout, value)
            assertEquals(20L, Cli.parseArgs(listOf("--timeout", "20"), run).second.timeout, value)
            assertEquals(3L, Cli.parseArgs(listOf("--timeout-seconds", "3"), run).second.timeout, value)
        }
    }

    /**
     * cli-contract.md 4, the two limits: 48 hex characters in a row, and a whole value of 60 to 130 characters that is hex but for
     * one or two of them. What the environment gives the tool counts as typed.
     */
    @Test fun whatMayBeAKey() {
        fun named(n: Int) = "<$n hex characters, not repeated: they may be a key>"
        fun whole(n: Int) = "<$n characters, not repeated: they may be a key>"
        val run = "3a7c".repeat(12)
        val slip = "11".repeat(15) + "1O" + "11".repeat(16)   // a key with 'O' for a digit in its middle: no 48 hex characters in a row
        val short = run.take(47).replace("3", "5")
        try {
            Typed.forget()
            Typed.note(run, short)
            assertEquals("got: " + named(48), Typed.without("got: " + run.uppercase()))
            assertEquals("got: $short", Typed.without("got: $short"))   // 47: shown
            Typed.forget()
            for ((typed, said) in listOf(slip to slip, "0x$slip" to "0x$slip", "--fee=$slip" to slip, "{\"amount\": \"$slip\"}" to slip,
                slip.take(30) + "\n" + slip.drop(30) to slip.take(30) + "\n" + slip.drop(30), "--$slip" to slip, slip.take(60) to slip.take(60), slip + "ab".repeat(33) to slip + "ab".repeat(33))) {
                Typed.note(typed)
                assertEquals("got: ${whole(said.length)}.", Typed.without("got: ${said.uppercase()}."), typed)
                Typed.forget()
            }
            // no key with a slip: too short, too long, three characters that are no hex, or all of it hex (the run's limit then)
            for (typed in listOf(slip.take(59), List(3) { "1".repeat(43) }.joinToString("O"), slip.take(20) + "xyz" + slip.drop(23), "11".repeat(23) + "1")) {
                Typed.note(typed)
                assertEquals("got: $typed.", Typed.without("got: $typed."), typed)
                Typed.forget()
            }
            // a hash nobody typed stays, whatever was typed beside it
            Typed.note(slip)
            assertEquals("hash " + "cd".repeat(32), Typed.without("hash " + "cd".repeat(32)))
        } finally { Typed.forget() }
        // the environment's values the tool reads: a refusal that quotes one does not repeat it
        val key = "3a7c".repeat(16)
        for ((name, value, args) in listOf(Triple("ZBC_API", "ftp://$key", listOf("--genesis", ab)), Triple("ZBC_API", "http://$key.example:99999", listOf("--genesis", ab)),
            Triple("ZOOBC_GENESIS_HASH", key + "zz", listOf("--offline")), Triple("ZOOBC_GENESIS_HASH", slip, listOf("--offline")))) {
            val (rc, out, err) = cli(listOf("send-zbc", seed, to, "1", "--fee", "1000") + args, env = mapOf(name to value))
            assertEquals(2, rc, "$name $value $out")
            assertFalse(key in out + err, name); assertFalse(slip in out + err, name)
        }
    }

    /**
     * commands.md 3: a line of the file counts as typed. A key in any column, whole, cut short or with a wrong character, is named
     * by its line and its place and not shown: by the command, and by the library's reader on its own.
     */
    @Test fun aLineOfABatchFileRepeatsNoKey() {
        val key = "3a7c".repeat(16)
        val slip = "11".repeat(15) + "1O" + "11".repeat(16)
        val good = mapOf("send-zbc-batch" to "$to,1\n", "transfer-token-batch" to "42,$to,1\n")
        var runs = 0
        for (bad in listOf(key, key.take(48), slip, key.uppercase())) {
            for ((command, line) in listOf("send-zbc-batch" to "$bad,2", "send-zbc-batch" to "$to,$bad", "transfer-token-batch" to "42,$bad,2", "transfer-token-batch" to "$bad,$to,2",
                "transfer-token-batch" to "42,$to,$bad")) {
                val content = good[command]!! + line + "\n"
                val folder = Files.createTempDirectory("zbc-pay").toFile()
                val (rc, out, err) = try { cli(listOf(command, seed, File(folder, "pay.csv").also { it.writeText(content) }.path, "--genesis", ab, "--offline")) } finally { folder.deleteRecursively() }
                assertEquals(2, rc, "$command $out")
                assertTrue("pay.csv line 2: " in out, out)
                assertFalse(bad.lowercase() in (out + err).lowercase(), command)
                Typed.forget()
                val refused = assertFailsWith<ToolError> { Commands.readBatch(command, "pay.csv", content.toByteArray()) }
                assertFalse(bad.lowercase() in refused.text.lowercase(), command)
                Typed.forget()
                runs++
            }
        }
        assertEquals(20, runs)
    }

    /** commands.md 12.6: a 405 is a gateway's answer; the hint is in the JSON, and with --verbose on standard error. */
    @Test fun cancelAtAGatewayNamesTheWayOut() {
        StandIn { r -> if (r.method == "DELETE") StandIn.Answer(405, "{\"error\": \"Method Not Allowed\"}") else StandIn.Answer(404, "{}") }.use { gateway ->
            val args = listOf("cancel-pending", seed, ab, "--genesis", "cd".repeat(32), "--timestamp", "1700000000", "--api", gateway.url)
            val (rc, out, err) = cli(args)
            assertEquals(listOf("6", "405", ""), listOf(rc.toString(), s(parsed(out), "http_code"), err))
            assertTrue(s(parsed(out), "hint").startsWith("this address takes no cancel (a gateway passes only GET and POST): give the API of the node"))
            val (rc2, _, err2) = cli(args + "--verbose")
            assertEquals(6, rc2)
            assertEquals("Hint: this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080\n", err2)
            assertTrue(gateway.requests.all { it.startsWith("DELETE /api/v1/transactions/pending/") } && gateway.requests.size == 2, gateway.requests.toString())
        }
    }

    /**
     * cli-contract.md 7: a port refuses a plus sign before a number and a space around it. The C++ tools take both, so these are
     * no cases of cli.json; a number that is no number in --json-input is a usage error, never an internal one.
     */
    @Test fun aNumberIsDigitsOnly() {
        val off = listOf("--genesis", ab, "--timestamp", "1700000000", "--offline")
        val held = listOf("--escrow-approver", to, "--escrow-timeout")
        fun usage(args: List<String>, stdin: String? = null, what: String = "") {
            val (rc, out, _) = cli(args, stdin)
            assertEquals(2 to "usage", rc to s(parsed(out), "error_class"), "$what $args ${stdin ?: ""}")
        }
        for (args in listOf(listOf("send-zbc", seed, to, "5", "--fee", "+5"), listOf("send-zbc", seed, to, "5", "--fee", " 5"), listOf("send-zbc", seed, to, "5", "--fee", "5 "),
            listOf("send-zbc", seed, to, "+5"), listOf("send-zbc", seed, to, " 5 "), listOf("send-zbc", seed, to, "5", "+7"), listOf("send-zbc", seed, to, "5", " 7"),
            listOf("mint-token", seed, "+7", "1"), listOf("mint-token", seed, " -7", "1"), listOf("send-zbc", seed, to, "5") + held + "+1800000000",
            listOf("send-zbc", seed, to, "5") + held + listOf("1800000000", "--escrow-commission", " 1"))) usage(args + off)
        val js = mapOf<String, Any?>("sender_privkey" to seed, "recipient" to to, "amount" to "5")
        fun escrow(vararg more: Pair<String, Any?>) = obj(*(mapOf<String, Any?>("approver" to to, "timeout" to 1800000000L) + more).toList().toTypedArray())
        fun input(vararg more: Pair<String, Any?>) = obj(*(js + more).toList().toTypedArray()).toString()
        for (more in listOf("fee" to "+5", "fee" to " 5", "amount" to " 5", "amount" to "+5", "timestamp" to "+1700000000", "escrow" to escrow("timeout" to "+1800000000"),
            "escrow" to escrow("timeout" to " 1800000000"), "escrow" to escrow("commission" to "7 "), "escrow" to escrow("commission" to ""), "escrow" to escrow("timeout" to 1e9)))
            usage(listOf("send-zbc", "--json-input") + off, input(more))
        // The digits are 0 to 9 and a line end is a space like any other: a pattern's \d also takes the digits of other scripts, and its $
        // stands before a last line end too. The C++ tools refuse these forms (cases "a number in ..." of cli.json have three of them).
        var refused = 0
        for (form in listOf("\u0661\u0662", "\uff11\uff12", "7\n", "\n7", "7\r")) {
            val runs = arrayListOf<Pair<List<String>, String?>>(listOf("send-zbc", seed, to, form) to null, listOf("send-zbc", seed, to, "5", "--fee", form) to null,
                listOf("send-zbc", seed, to, "5", form) to null, listOf("send-zbc", seed, to, "5", "--timeout", form) to null, listOf("send-zbc", seed, to, "5") + held + form to null,
                listOf("send-zbc", seed, to, "5") + held + listOf("1800000000", "--escrow-commission", form) to null, listOf("mint-token", seed, form, "1") to null,
                listOf("mint-token", seed, "7", form) to null, listOf("set-split-policy", seed, "$to=$form") to null)
            for (more in listOf("fee" to form, "amount" to form, "timestamp" to form, "escrow" to escrow("timeout" to form), "escrow" to escrow("commission" to form)))
                runs.add(listOf("send-zbc", "--json-input") to input(more))
            for ((args, stdin) in runs) { usage(args + off, stdin, form); refused++ }
            usage(listOf("send-zbc", seed, to, "5", "--timestamp", form, "--genesis", ab, "--offline"), null, "--timestamp")
        }
        assertEquals(70, refused)
        for (form in listOf("\u0661\u0662", "\uff11\uff12")) assertFailsWith<ToolError> { Commands.readBatch("send-zbc-batch", "pay.csv", "$to,$form\n".toByteArray()) }   // a line of a batch
        for (bad in listOf("ab".repeat(31) + "a\n", "ab".repeat(31) + "\na")) usage(listOf("send-zbc", bad, to, "5") + off, null, "a key that ends in a line end")   // 63 hex characters and a line end are no 64
        for ((args, stdin) in listOf(listOf("send-zbc", seed, to, "5", "7") to null, listOf("mint-token", seed, "-7", "1", "--fee", "0") to null,
            listOf("send-zbc", "--json-input") to input("fee" to "7", "escrow" to escrow("timeout" to "1800000000", "commission" to 0)))) {
            val (rc, out, _) = cli(args + off, stdin)
            assertEquals(0, rc, out)
        }
    }

    private val infoText = "{\"signing_version\": 2, \"genesis_hash\": \"$ab\"}"
    private fun price(client: Client) = client.estimateFee(listOf("type" to "1", "body_length" to "8", "message_length" to "0"))

    /** api.md: an answer is read up to 4 MiB; a longer one is an error of its own, exit 3, whatever the route and the status. */
    @Test fun anAnswerOfANodeIsReadUpTo4Mib() {
        assertEquals(4 * 1024 * 1024, Client.ANSWER_LIMIT)
        val limit = Client.ANSWER_LIMIT
        val sizes = mapOf("/exact/api/v1/node/info" to (200 to limit), "/long/api/v1/node/info" to (200 to limit + 1), "/refusal/api/v1/node/info" to (500 to limit + 1),
            "/long/api/v1/blockchain/estimate-fee" to (200 to limit + 1))
        StandIn { r ->
            val (status, size) = sizes[r.path.substringBefore('?')] ?: (404 to 2)
            StandIn.Answer(status, if (size > infoText.length) infoText.toByteArray() + ByteArray(size - infoText.length) { ' '.code.toByte() } else "{}".toByteArray())
        }.use { node ->
            assertEquals(ab, hex(Client(node.url + "/exact").signingRule().genesisHash))
            for (prefix in listOf("/long", "/refusal")) {
                val e = assertFailsWith<ToolError>(prefix) { Client(node.url + prefix).signingRule() }
                assertEquals(3, e.code, prefix); assertTrue("longer than 4 MiB" in e.text, e.text); assertTrue(e is AnswerTooLong)
            }
            assertNull(price(Client(node.url + "/long")))   // no answer: the default fee
            val (rc, out, _) = cli(listOf("send-zbc", seed, to, "5", "--fee", "1000", "--api", node.url + "/long"))
            val j = parsed(out)
            assertEquals(listOf("3", "3", "node_unreachable"), listOf(rc.toString(), s(j, "exit_code"), s(j, "error_class")), out)
            assertTrue("longer than 4 MiB" in s(j, "error"))
        }
        // --timeout bounds each wait on the node, not the whole call: the help says so
        val help = cli(listOf("send-zbc", "--help")).second
        assertTrue("Bound for each wait on the node" in help); assertFalse("Bound for each HTTP call" in help)
    }

    /**
     * api.md: an answer that ends before the length its header names was not received: exit 3, whatever part of it arrived and
     * whether that part can be read as JSON. For the chain: nothing is signed. For the price: no answer. For a submission: unknown.
     */
    @Test fun anAnswerCutShortIsNoAnswer() {
        val posted = java.util.Collections.synchronizedList(ArrayList<String>())
        StandIn { r ->
            val cut = r.path.split("/")[1]; val route = r.path.substringBefore('?').split("/", limit = 3)[2]
            if (r.method == "POST") posted.add(String(r.body))
            var (status, data, short) = when (route) {
                "api/v1/node/info" -> Triple(200, infoText, cut == "cutinfo")
                "api/v1/blockchain/estimate-fee" -> Triple(200, "{\"minimum_fee\": 5200000}", cut == "cutprice")
                "api/v1/transactions" -> Triple(if (cut == "cut500") 500 else 200, "{\"status\": \"staging\"}", cut == "cutpost" || cut == "cut500")
                else -> Triple(404, "{}", false)
            }
            if (cut == "empty204") { status = 204; data = ""; short = true }   // an answer that has no body by its status: a length in its header names nothing that is owed
            StandIn.Answer(status, data.toByteArray(), data.toByteArray().size + if (short) 40 else 0)   // then the connection closes: 40 bytes never come
        }.use { node ->
            val url = node.url
            val nothing = JsonObject(emptyMap())
            assertEquals(ab, hex(Client("$url/whole").signingRule().genesisHash))
            assertEquals(BigInteger.valueOf(5200000), price(Client("$url/whole")))
            assertEquals(3, assertFailsWith<ToolError> { Client("$url/cutinfo").signingRule() }.code)
            assertNull(price(Client("$url/cutprice")))   // no answer: the default fee
            for (cut in listOf("cutpost", "cut500")) {
                val e = assertFailsWith<ToolError>(cut) { Client("$url/$cut").submit(nothing) }
                assertEquals(3 to null, e.code to e.extra["outcome"], cut)
            }
            Client("$url/empty204").submit(nothing).let { assertEquals(204 to "", it.status to it.text) }
            posted.clear()
            val pay = listOf("send-zbc", seed, to, "5")
            cli(pay + listOf("--fee", "1000", "--api", "$url/cutinfo")).let { (rc, out, _) -> assertEquals(listOf("3", "node_unreachable", "0"), listOf(rc.toString(), s(parsed(out), "error_class"), posted.size.toString()), out) }
            cli(pay + listOf("--api", "$url/cutprice", "--genesis", ab, "--timestamp", "1700000000")).let { (rc, out, err) ->
                assertEquals(6 to "5000000", rc to s(parsed(posted.last()), "fee"), out)   // the default; this stand-in names no hash, so exit 6
                assertFalse("the node names" in err)
            }
            for (cut in listOf("cutpost", "cut500")) {
                val (rc, out, _) = cli(pay + listOf("--fee", "1000", "--api", "$url/$cut"))
                val j = parsed(out)
                assertEquals(listOf("3", "node_unreachable", "unknown"), listOf(rc.toString(), s(j, "error_class"), s(j, "outcome")), out)
            }
        }
    }

    /**
     * api.md: an answer is whole by the length it names. One that names two lengths that differ names none: which of them is whole
     * cannot be said, so it is no answer, exit 3, whichever of the two the bytes that came fit.
     */
    @Test fun anAnswerThatNamesTwoLengthsIsNoAnswer() {
        val posted = java.util.Collections.synchronizedList(ArrayList<JsonObject>())
        StandIn { r ->
            val parts = r.path.substringBefore('?').split("/", limit = 3)   // "", <the other length, or "one">, <route>
            val other = when (parts[1]) { "one" -> emptyList(); "same" -> listOf("Content-Length: ${infoText.toByteArray().size}"); else -> listOf("Content-Length: ${parts[1]}") }
            val twice = if (parts[2] == "api/v1/node/info") other else emptyList()
            if (r.method == "POST") {
                val payload = parsed(String(r.body)); posted.add(payload)
                StandIn.Answer(200, obj("status" to "staging", "transaction_hash" to hashOf(payload)).toString(), if (parts[1] == "same") emptyList() else other)
            } else if (parts[2] == "api/v1/node/info") StandIn.Answer(200, infoText, twice)
            else StandIn.Answer(404, "{\"error\": \"not found\"}")
        }.use { node ->
            val size = infoText.toByteArray().size
            val pay = listOf("send-zbc", seed, to, "5", "--fee", "1000", "--timestamp", "1700000000")
            for (first in listOf("5", "2", "${size + 40}", "0")) {   // the first names less, or more, than the second, which is the body's
                posted.clear()
                val e = assertFailsWith<ToolError>(first) { Client("${node.url}/$first").signingRule() }
                assertEquals(3, e.code, first); assertTrue("names two lengths" in e.text, e.text)
                val (rc, out, _) = cli(pay + listOf("--api", "${node.url}/$first"))
                assertEquals(listOf("3", "node_unreachable", "0"), listOf(rc.toString(), s(parsed(out), "error_class"), posted.size.toString()), out)
                // a submission answered so: sent, and whether it was taken is not known
                val (rc2, out2, _) = cli(pay + listOf("--genesis", ab, "--api", "${node.url}/$first"))
                val j = parsed(out2)
                assertEquals(listOf("3", "unknown", "1", hashOf(posted.single())), listOf(rc2.toString(), s(j, "outcome"), posted.size.toString(), s(j, "transaction_hash")), out2)
                assertTrue("names two lengths" in s(j, "error"), out2)
            }
            // the same length named twice is one length; so is one header
            for (same in listOf("same", "one")) {
                posted.clear()
                assertEquals(ab, hex(Client("${node.url}/$same").signingRule().genesisHash))
                assertEquals(0, cli(pay + listOf("--api", "${node.url}/$same")).first)
                assertEquals(1, posted.size)
            }
        }
    }

    /**
     * api.md: NaN, Infinity and -Infinity are no JSON, and neither are bytes that are no UTF-8 or half of a surrogate pair. A body that holds one is read as a
     * body that is no JSON at all, whatever else stands in it: it names no chain and no price, refuses nothing and accepts nothing.
     */
    @Test fun anAnswerThatIsNoJsonIsNoAnswerOfANode() {
        val info = "{\"signing_version\": 2, \"genesis_hash\": \"$ab\""
        val odd = mapOf("nan" to "\"x\": NaN".toByteArray(), "inf" to "\"x\": Infinity".toByteArray(), "ninf" to "\"x\": -Infinity".toByteArray(),
            "utf8" to "\"x\": \"".toByteArray() + byteArrayOf(0xff.toByte(), 0xfe.toByte()) + "\"".toByteArray(), "half" to "\"x\": \"\\ud800\"".toByteArray(),
            "name" to "\"\\udc00\": 1".toByteArray(), "twice" to "\"x\": \"\\ud800\", \"x\": 1".toByteArray(), "whole" to "\"x\": 1".toByteArray())
        val posted = java.util.Collections.synchronizedList(ArrayList<JsonObject>())
        StandIn { r ->
            val (where, how, route) = r.path.substringBefore('?').split("/", limit = 4).drop(1)
            var (status, said) = when (route) {
                "api/v1/node/info" -> 200 to info
                "api/v1/blockchain/estimate-fee" -> 200 to "{\"minimum_fee\": 5200000"
                "api/v1/transactions" -> 400 to "{\"error\": \"insufficient balance\""
                else -> 404 to "{\"error\": \"not found\""
            }
            if (r.method == "POST") {
                val payload = parsed(String(r.body)); posted.add(payload)
                if (where == "post200") { status = 200; said = "{\"status\": \"staging\", \"transaction_hash\": \"${hashOf(payload)}\"" }
            }
            val mine = where == when (route) { "api/v1/node/info" -> "info"; "api/v1/blockchain/estimate-fee" -> "price"; else -> if (r.method == "POST") where else "" }
            StandIn.Answer(status, said.toByteArray() + ", ".toByteArray() + odd[if (mine) how else "whole"]!! + "}".toByteArray())
        }.use { node ->
            val url = node.url
            val pay = listOf("send-zbc", seed, to, "5", "--timestamp", "1700000000")
            val known = listOf("--genesis", ab)
            assertEquals(ab, hex(Client("$url/info/whole").signingRule().genesisHash))
            assertEquals(BigInteger.valueOf(5200000), price(Client("$url/price/whole")))
            assertEquals(0, cli(pay + listOf("--fee", "1000", "--api", "$url/post200/whole") + known).first)
            assertEquals(4, cli(pay + listOf("--fee", "1000", "--api", "$url/post400/whole") + known).first)   // a node's refusal: insufficient balance
            var taken = 0
            for (how in odd.keys - "whole") {
                posted.clear()
                assertEquals(3, assertFailsWith<ToolError>(how) { Client("$url/info/$how").signingRule() }.code, how)   // the chain: nothing is signed for it
                cli(pay + listOf("--fee", "1000", "--api", "$url/info/$how")).let { (rc, out, _) -> assertEquals(3 to 0, rc to posted.size, "$how $out"); taken++ }
                assertNull(price(Client("$url/price/$how")), how)   // the price: no answer
                cli(pay + listOf("--api", "$url/price/$how") + known).let { (_, out, err) -> assertEquals("5000000" to false, s(posted.last(), "fee") to ("the node names" in err), "$how $out") }
                cli(pay + listOf("--fee", "1000", "--api", "$url/post400/$how") + known).let { (rc, out, _) ->   // a 400: in no node's words, so no refusal
                    assertEquals(listOf("3", "node_unreachable", "unknown"), listOf(rc.toString(), s(parsed(out), "error_class"), s(parsed(out), "outcome")), "$how $out") }
                cli(pay + listOf("--fee", "1000", "--api", "$url/post200/$how") + known).let { (rc, out, _) ->   // a 200 with the hash: names no transaction
                    assertEquals(listOf("6", "rejected", "unknown"), listOf(rc.toString(), s(parsed(out), "error_class"), s(parsed(out), "outcome")), "$how $out") }
            }
            assertEquals(7, taken)
        }
    }

    /**
     * api.md: no redirect is followed, of a submission or of a question. The stand-in answers with a redirect to a route of its own
     * that would answer well; nothing may arrive there, and what the first address said is what counts.
     */
    @Test fun noRedirectIsFollowed() {
        val posted = java.util.Collections.synchronizedList(ArrayList<JsonObject>())
        var url = ""
        StandIn { r ->
            val parts = r.path.substringBefore('?').split("/", limit = 4)   // "", <what is redirected>, <status>, <route>
            val (what, status, route) = Triple(parts[1], parts[2].toInt(), "/" + parts[3])
            val there = listOf("Location: $url/elsewhere/200$route")
            val payload = if (r.method == "POST") parsed(String(r.body)).also { posted.add(it) } else null
            when {
                payload != null && what == "post" -> StandIn.Answer(status, "{}", there)
                payload != null -> StandIn.Answer(200, obj("status" to "staging", "transaction_hash" to hashOf(payload)).toString())
                route == "/api/v1/node/info" && what == "info" -> StandIn.Answer(status, "{}", there)
                route == "/api/v1/node/info" -> StandIn.Answer(200, infoText)
                route == "/api/v1/blockchain/estimate-fee" && what == "price" -> StandIn.Answer(status, "{}", there)
                route == "/api/v1/blockchain/estimate-fee" -> StandIn.Answer(200, "{\"minimum_fee\": 6000000}")   // more than the default: followed, it would be signed
                else -> StandIn.Answer(404, "{\"error\": \"not found\"}")
            }
        }.use { node ->
            url = node.url
            val pay = listOf("send-zbc", seed, to, "5", "--timestamp", "1700000000")
            for (status in listOf(301, 302, 303, 307, 308)) {
                // a submission: not sent, not sent on as a GET, and the words name where it pointed
                var api = "$url/post/$status"
                node.requests.clear(); posted.clear()
                var (rc, out, _) = cli(pay + listOf("--fee", "1000", "--genesis", ab, "--api", api))
                var j = parsed(out)
                assertEquals(listOf("3", "node_unreachable", "not_sent"), listOf(rc.toString(), s(j, "error_class"), s(j, "outcome")), out)
                assertEquals("the API at $api answered a redirect (HTTP $status to $url/elsewhere/200/api/v1/transactions) and took nothing; give the address it names as --api", s(j, "error"))
                assertEquals(listOf("POST /post/$status/api/v1/transactions"), node.requests.toList())
                assertEquals(hashOf(posted.single()), s(j, "transaction_hash"))
                val client = Client(api)
                val reply = client.submit(posted.single())
                assertEquals(listOf(status.toString(), "not_sent"), listOf(reply.status.toString(), Client.judgePost(reply.status, reply.body(), s(j, "transaction_hash"), api, client.location).first))
                assertEquals(2, node.requests.size, node.requests.toString())
                assertFailsWith<ToolError> { client.submitOrThrow(posted.first(), s(j, "transaction_hash")) }
                assertEquals(3, node.requests.size, node.requests.toString())

                // the chain to sign for: nothing is signed, and the chain is not learned from the address the answer names
                api = "$url/info/$status"
                node.requests.clear(); posted.clear()
                cli(pay + listOf("--fee", "1000", "--api", api)).let { rc = it.first; out = it.second }
                j = parsed(out)
                assertEquals(listOf("3", "0"), listOf(rc.toString(), posted.size.toString()), out)
                assertEquals("cannot read /api/v1/node/info from $api (HTTP $status) to learn which chain to sign for; pass --genesis <hex> to sign for a known chain", s(j, "error"))
                assertEquals(listOf("GET /info/$status/api/v1/node/info"), node.requests.toList())
                assertEquals(3, assertFailsWith<ToolError> { Client(api).signingRule() }.code)
                assertEquals(2, node.requests.size, node.requests.toString())

                // the price: no answer, so the default is signed, not the price of the address the answer names
                api = "$url/price/$status"
                node.requests.clear(); posted.clear()
                cli(pay + listOf("--api", api)).let { rc = it.first; out = it.second }
                assertEquals(listOf("0", "5000000"), listOf(rc.toString(), posted.joinToString(",") { s(it, "fee") }), out)
                assertEquals(listOf("GET /price/$status/api/v1/node/info", "GET /price/$status/api/v1/blockchain/estimate-fee", "POST /price/$status/api/v1/transactions"),
                    node.requests.map { it.substringBefore('?') })
                assertNull(price(Client(api)))
                assertEquals(4, node.requests.size, node.requests.toString())
            }
            assertEquals(BigInteger.valueOf(6000000), price(Client("$url/elsewhere/200")))   // the route a redirect names does answer
        }
    }

    /** signing.md 3: an escrow that funds a request ends with the mark 01, four zero bytes and the request's id; without one, with 00. */
    @Test fun theEscrowBlockOfARequest() {
        val approver = KeyPair.fromHex("22".repeat(32)).accountBytes
        val head = hex(approver) + "0700000000000000" + "00f1536500000000" + "02000000" + "6f6b"
        assertEquals(head + "01" + "00000000" + "2a00000000000000", hex(Escrow(to, 7, 1700000000, "ok", escrowRequestId = 42).toBytes()))
        assertEquals(head + "01" + "00000000" + "fbffffffffffffff", hex(Escrow("", 7, 1700000000, "ok", approver, -5).toBytes()))   // an id is signed: -5 is one
        assertEquals(head + "00", hex(Escrow(to, 7, 1700000000, "ok").toBytes()))
        assertEquals(obj("approver_address" to hex(approver), "commission" to 7, "timeout" to 1700000000, "instruction" to "ok", "multi_party" to true, "escrow_request_id" to "42"),
            Escrow(to, 7, 1700000000, "ok", escrowRequestId = 42).toPayload())
    }

    /** api.md 3c: the ceiling of 5 ZBC holds for a multisig's inner fee as for the outer one: exactly 500000000 is signed, one more is refused. */
    @Test fun theCeilingOfAMultisigsInnerFee() {
        var named = 0L
        val posted = java.util.Collections.synchronizedList(ArrayList<JsonObject>())
        StandIn { r ->
            if (r.method == "POST") { val payload = parsed(String(r.body)); posted.add(payload); StandIn.Answer(200, obj("status" to "staging", "transaction_hash" to hashOf(payload)).toString()) }
            else if (r.path == "/api/v1/blockchain/estimate-fee?type=1&body_length=8&message_length=0") StandIn.Answer(200, obj("minimum_fee" to named).toString())
            else StandIn.Answer(404, "{\"error\": \"not found\"}")
        }.use { node ->
            val one = KeyPair.fromHex(seed).address
            val args = listOf("multisig", seed, "$one,$to", "2", "0", seed, to, "1000", "--fee", "7000000", "--timestamp", "1700000123", "--genesis", ab, "--api", node.url)
            named = 500000001
            val (rc, out, _) = cli(args)
            assertEquals(listOf("2", "usage", "0"), listOf(rc.toString(), s(parsed(out), "error_class"), posted.size.toString()), out)
            assertEquals("the node at ${node.url} names a fee of 500000001 atomic units for this transaction of 8 bytes, above the 5 ZBC this tool pays without being told: " +
                "ask another node, or give the inner fee if it is meant; nothing was signed", s(parsed(out), "error"))
            named = 500000000
            val (rc2, out2, err2) = cli(args)
            assertEquals(listOf("0", "500000000", "1"), listOf(rc2.toString(), s(parsed(out2), "inner_fee"), posted.size.toString()), out2)
            assertTrue("the inner fee: 500000000 atomic units" in err2, err2)
            // a typed inner fee above it stands: it is the signer's own
            val (rc3, out3, _) = cli(args.take(8) + "500000001" + args.drop(8))
            assertEquals(listOf("0", "500000001"), listOf(rc3.toString(), s(parsed(out3), "inner_fee")), out3)
        }
    }

    /**
     * cli-contract.md 2: the node's URL is read by one rule, the C++ tools' own. Another scheme is refused before anything is asked:
     * a language's own URL library would open a file for file:// and read it as a node's answer.
     */
    @Test fun theNodeUrlIsHttpOrHttpsAndNothingElse() {
        for ((url, asked) in listOf("http://localhost:8080" to "http://localhost:8080", "https://Node.Example.org/" to "https://node.example.org", "HTTP://h:80/prefix/" to "http://h:80/prefix",
            "node.example.org:8080" to "http://node.example.org:8080", "nonsense" to "http://nonsense", "http://[::1]:8080/a" to "http://[::1]:8080/a", "http://h:00080" to "http://h:80",
            "http://h/a/b//" to "http://h/a/b")) assertEquals(asked to "", Client.nodeUrl(url), url)
        for ((url, why) in listOf("ftp://h" to "is neither http:// nor https://", "file:///var/lib/node" to "is neither http:// nor https://", "http://" to "names no host", "" to "names no host",
            "//h" to "names no host", "http://:80" to "names no host", "http://h:0" to "a port that is not a number", "http://h:65536" to "a port that is not a number",
            "http://h:" to "a port that is not a number", "http://h:8o" to "a port that is not a number", "http://h:\u0668\u0660" to "a port that is not a number",
            "http://u:p@h" to "its host part holds", "http://h/a?b" to "its path holds", "http://h/a#b" to "its path holds", "http://h/a b" to "its path holds",
            "http://h\\x" to "its host part holds", "http://h/a\n" to "its path holds", "http://[::1" to "does not close it", "http://[::1]x" to "that is not a port",
            "http://[::g]" to "a malformed IPv6 address", "http://a:1:2" to "more than one ':'")) {
            val (asked, refused) = Client.nodeUrl(url)
            assertEquals(listOf("", "true", "true"), listOf(asked, refused.startsWith("the node URL $url ").toString(), (why in refused).toString()), "$url: $refused")
            assertEquals(2, assertFailsWith<ToolError>(url) { Client(url).nodeInfo() }.code, url)   // the library makes no request for it
        }
        val pay = listOf("send-zbc", seed, to, "5", "--fee", "1000")
        val folder = Files.createTempDirectory("zbc-node").toFile()   // a folder that answers like a node, for a library that opens files
        try {
            File(folder, "api/v1/node").mkdirs(); File(folder, "api/v1/node/info").writeText(infoText)
            assertEquals(2, assertFailsWith<ToolError> { Client("file://$folder").signingRule() }.code)
            val (rc, out, _) = cli(pay + listOf("--api", "file://$folder"))
            assertEquals(2 to "usage", rc to s(parsed(out), "error_class"), out)
            assertTrue("is neither http:// nor https://" in s(parsed(out), "error"))
        } finally { folder.deleteRecursively() }
        StandIn { r -> StandIn.Answer(200, if (r.path == "/prefix/api/v1/node/info") infoText else "{}") }.use { node ->   // a text without a scheme is a host, asked over http; the path is the API's prefix
            val port = node.url.substringAfterLast(':')
            for (url in listOf("127.0.0.1:$port/prefix", "HTTP://127.0.0.1:$port/prefix/", "http://127.0.0.1:$port/prefix")) assertEquals(ab, hex(Client(url).signingRule().genesisHash), url)
        }
    }

    /**
     * Under a locale that is not UTF-8 the Java runtime hands over U+FFFD for every typed character that is not ASCII. Such an
     * argument is refused, wherever it stands: signed, it would be a transaction or a message that says something else than was typed.
     */
    @Test fun anArgumentTheLocaleCouldNotReadIsRefused() {
        val lost = "caf\uFFFD\uFFFD"   // what LC_ALL=C makes of the two bytes of the last letter of a word typed in UTF-8
        val end = listOf("--genesis", ab, "--timestamp", "1700000000", "--offline")
        val runs = listOf(listOf("sign-message", seed, lost, "--genesis", ab), listOf("send-zbc", seed, to, "5", "--message", lost) + end,
            listOf("send-zbc", seed, to, "5", "--escrow-approver", to, "--escrow-timeout", "1800000000", "--escrow-instruction", lost) + end,
            listOf("decline-escrow-request", seed, "42", lost) + end, listOf("send-zbc-batch", seed, "payments-$lost.csv") + end, listOf(lost))
        for (args in runs) {
            val (rc, out, err) = cli(args)
            val j = parsed(out)
            assertEquals(listOf("2", "false", "usage", ""), listOf(rc.toString(), s(j, "success"), s(j, "error_class"), err), args.drop(2).toString())
            for (word in listOf("U+FFFD", "locale", "LC_ALL=C.UTF-8", "--json-input", "Nothing was signed")) assertTrue(word in s(j, "error"), word)
            assertEquals(listOf("success", "error", "exit_code", "error_class"), j.keys.toList())   // no signature, no bytes
        }
        val (rc, out, err) = cli(listOf("sign-message", seed, lost, "--genesis", ab, "--verbose"))
        assertEquals(2 to "", rc to out); assertTrue(err.startsWith("Error: an argument holds U+FFFD"), err)
        // the way out the words name: standard input is read as UTF-8 whatever the locale, and what is typed whole is signed whole
        val whole = "caf\u00e9"
        val typed = parsed(cli(listOf("sign-message", seed, whole, "--genesis", ab)).second)
        assertEquals("636166c3a9", s(typed, "message_hex"))
        val read = parsed(cli(listOf("sign-message", "--json-input", "--genesis", ab), obj("sender_privkey" to seed, "message" to whole).toString()).second)
        assertEquals(listOf("636166c3a9", s(typed, "signature")), listOf(s(read, "message_hex"), s(read, "signature")))
    }

    @Test fun cliMessages() {
        val m = load("messages.json")
        val vectors = rows(m, "vectors")
        for (v in vectors) {
            val hexIn = v["hex_input"]!!.jsonPrimitive.booleanOrNull == true
            val msg = if (hexIn) s(v, "message_hex") else s(v, "message")
            val flags = (if (hexIn) listOf("--hex") else emptyList()) + listOf("--genesis", s(v, "genesis_hash"))
            val (rc, out, _) = cli(listOf("sign-message", s(v, "seed"), msg) + flags)
            assertEquals(0, rc, out)
            parsed(out).let { assertEquals(listOf("ZBC-MSG-v2", s(v, "genesis_hash"), s(v, "signature")), listOf(s(it, "scheme"), s(it, "genesis_hash"), s(it, "signature"))) }
            val (rc2, out2, _) = cli(listOf("verify-message", s(v, "address"), msg, s(v, "signature")) + flags)
            parsed(out2).let { assertEquals(listOf("0", "true", "ZBC-MSG-v2", s(v, "digest")), listOf(rc2.toString(), s(it, "valid"), s(it, "scheme"), s(it, "digest"))) }
        }
        // sign-message needs the genesis: no node answers at the default --api, 'v1' is not a chain
        cli(listOf("sign-message", s(vectors[0], "seed"), "hello zoobc")).let { (rc, out, _) -> assertEquals(3, rc, out) }
        cli(listOf("sign-message", s(vectors[0], "seed"), "hello zoobc", "--genesis", "v1")).let { (rc, out, _) -> assertEquals(2 to "usage", rc to s(parsed(out), "error_class"), out) }
        val accepted = System.currentTimeMillis() / 1000 < Message.V1_SUNSET   // v1 signatures verify until the sunset, never after it
        for (v in rows(m, "legacy_v1")) {
            val hexIn = v["hex_input"]!!.jsonPrimitive.booleanOrNull == true
            val msg = if (hexIn) s(v, "message_hex") else s(v, "message")
            for (genesis in listOf(emptyList(), listOf("--genesis", s(vectors[0], "genesis_hash")))) {
                val (rc, out, _) = cli(listOf("verify-message", s(v, "address"), msg, s(v, "signature")) + (if (hexIn) listOf("--hex") else emptyList()) + genesis)
                val j = parsed(out)
                if (accepted) assertEquals(listOf("0", "true", "ZBC-MSG-v1 (accepted until 2026-12-01)", s(v, "digest")), listOf(rc.toString(), s(j, "valid"), s(j, "scheme"), s(j, "digest")), s(v, "message"))
                else assertEquals(10 to "false", rc to s(j, "valid"), s(v, "message"))
            }
        }
        for (n in rows(m, "invalid")) {
            val genesis = if (s(n, "genesis_hash").isNotEmpty()) listOf("--genesis", s(n, "genesis_hash")) else emptyList()
            val (rc, out, _) = cli(listOf("verify-message", s(n, "address"), s(n, "message"), s(n, "signature")) + genesis)
            assertEquals(n["exit_code"]!!.jsonPrimitive.int, rc, s(n, "case"))
            assertEquals(s(n, "error_class"), s(parsed(out), "error_class"), s(n, "case"))
        }
    }

    @Test fun cliJsonInputAndEnvKey() {
        val v = rows(load("transactions.json"), "vectors")[0]; val p = params(v)
        val stdin = obj("sender_privkey" to s(v, "key"), "recipient" to p["recipient"], "amount" to p["amount"], "fee" to v["fee"], "timestamp" to v["timestamp"], "offline" to true).toString()
        val (code, out, err) = cli(listOf("send-zbc", "--json-input", "--genesis", s(v, "genesis")), stdin)
        assertEquals(0, code, out + err); assertEquals(v["expected"]!!.jsonObject["transaction_hash"], parsed(out)["transaction_hash"])
        for (args in listOf(listOf(p["recipient"]!!, p["amount"]!!), listOf("-", p["recipient"]!!, p["amount"]!!))) {
            val (c2, o2, e2) = cli(listOf("send-zbc") + args + listOf("--timestamp", s(v, "timestamp"), "--genesis", s(v, "genesis"), "--offline"), env = mapOf("ZBC_KEY" to s(v, "key")))
            assertEquals(0, c2, o2 + e2); assertEquals(v["expected"]!!.jsonObject["transaction_hash"], parsed(o2)["transaction_hash"])
        }
    }

    @Test fun encryption() {
        val d = load("encryption.json")
        for (k in rows(d, "keys")) {
            assertEquals(s(k, "x25519_public_key"), hex(Encryption.ed25519PublicKeyToX25519(unhex(s(k, "public_key")))))
            assertEquals(s(k, "x25519_secret_key"), hex(Encryption.ed25519SeedToX25519(unhex(s(k, "seed")))))
            assertEquals(s(k, "x25519_public_key"), hex(Encryption.x25519Base(unhex(s(k, "x25519_secret_key")))))
        }
        for (v in rows(d, "sealed")) {
            val f = Encryption.seal(unhex(s(v, "plaintext_hex")), unhex(s(v, "recipient_public_key")), unhex(s(v, "ephemeral_secret_key")))
            assertEquals(s(v, "message_field"), hex(f), s(v, "name"))
            assertEquals(s(v, "plaintext_hex"), hex(Encryption.openSealed(f, unhex(s(v, "recipient_seed")))!!), s(v, "name"))
        }
        for (v in rows(d, "samples")) assertEquals(s(v, "plaintext_hex"), hex(Encryption.openSealed(unhex(s(v, "message_field")), unhex(s(v, "recipient_seed")))!!), s(v, "name"))
        for (v in rows(d, "invalid")) if (s(v, "message_field").all { it in "0123456789abcdef" })
            assertNull(Encryption.openSealed(unhex(s(v, "message_field")), unhex(s(v, "recipient_seed"))), s(v, "case"))
        val kp = KeyPair.fromHex(s(rows(d, "keys")[0], "seed"))
        val f = Encryption.seal("round trip".toByteArray(), kp.publicKey)
        assertEquals(10 + Encryption.SEALED_OVERHEAD, f.size)
        assertEquals("round trip", String(Encryption.openSealed(f, kp.seed)!!))
    }

    @Test fun cliEncryptAndDecrypt() {
        val d = load("encryption.json")
        val key = s(rows(d, "keys")[0], "seed")
        val smp = rows(d, "samples")[0]
        val (rc, out, err) = cli(listOf("send-zbc", key, s(smp, "recipient_address"), "1", "--message", s(smp, "plaintext"), "--encrypt", "--genesis", "v1", "--offline"))
        assertEquals(0, rc, out + err)
        val j = parsed(out)
        assertEquals(s(smp, "plaintext"), s(j, "message"))
        val field = s(j["payload"]!!.jsonObject, "message_hex")
        assertTrue(field.startsWith("5a424531") && field.length == 2 * (s(smp, "plaintext").toByteArray().size + 52))
        val (rc2, out2, err2) = cli(listOf("decrypt-message", s(smp, "recipient_seed"), field))
        assertEquals(0, rc2, out2 + err2)
        assertEquals(s(smp, "plaintext"), s(parsed(out2), "message"))
        for (v in rows(d, "samples")) {
            val (c, o, _) = cli(listOf("decrypt-message", s(v, "recipient_seed"), s(v, "message_field")))
            assertEquals(0 to s(v, "plaintext_hex"), c to s(parsed(o), "message_hex"), s(v, "name"))
        }
        for (v in rows(d, "invalid")) {
            val (c, o, _) = cli(listOf("decrypt-message", s(v, "recipient_seed"), s(v, "message_field")))
            assertEquals(v["exit_code"]!!.jsonPrimitive.int to s(v, "error_class"), c to s(parsed(o), "error_class"), s(v, "case"))
        }
        assertEquals(2, cli(listOf("send-zbc", key, "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045", "1", "--message", "x", "--encrypt", "--genesis", "v1", "--offline")).first)
    }
}
