// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc

import foundation.zoobc.zbc.cli.Cli
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.PrintStream
import java.nio.file.Files
import java.util.concurrent.TimeUnit
import kotlin.test.Test
import kotlin.test.assertEquals
import kotlin.test.assertFailsWith
import kotlin.test.assertFalse
import kotlin.test.assertNull
import kotlin.test.assertTrue

/**
 * Nothing is signed that was not said, and nothing is passed over: what a person, a file or a node says is of its kind or it is
 * refused. These are the places the recorded cases of spec/vectors cannot show.
 */
class SaidAndAnsweredTest {
    private val seed = "11".repeat(32)
    private val other = KeyPair.fromHex("22".repeat(32))
    private val to = other.address
    private val ab = "ab".repeat(32)
    private val offline = listOf("--genesis", ab, "--timestamp", "1700000000", "--offline")
    private fun hex(b: ByteArray) = Encoding.bytesToHex(b)
    private fun s(o: JsonObject, k: String) = JsonText.text(o[k]) ?: o[k]?.let { JsonText.words(it) } ?: ""
    private fun json(text: String) = JsonText.parse(text) as JsonObject

    private class Ran(val code: Int, val out: String, val err: String) {
        val json: JsonObject get() = JsonText.parse(out) as? JsonObject ?: throw AssertionError("not one JSON object: $out$err")
        val error: String get() = JsonText.text(json["error"]) ?: ""
    }

    private fun run(args: List<String>, stdin: ByteArray = ByteArray(0), env: Map<String, String> = emptyMap(), isTty: Boolean = false): Ran {
        val out = ByteArrayOutputStream(); val err = ByteArrayOutputStream()
        val code = Cli.run(args, Cli.Io(ByteArrayInputStream(stdin), PrintStream(out, true, "UTF-8"), PrintStream(err, true, "UTF-8"), { env[it] }, isTty))
        return Ran(code, out.toString("UTF-8"), err.toString("UTF-8"))
    }

    private fun <T> withFile(content: ByteArray, use: (String) -> T): T {
        val folder = Files.createTempDirectory("zbc-said").toFile()
        return try { use(File(folder, "given").also { it.writeBytes(content) }.path) } finally { folder.deleteRecursively() }
    }

    private fun bytes(vararg n: Int) = ByteArray(n.size) { n[it].toByte() }

    // ---- batch files (commands.md 3) -------------------------------------------------------------------

    @Test fun aListSavedByASpreadsheet() {
        val mark = bytes(0xef, 0xbb, 0xbf)
        fun read(content: ByteArray) = try { Commands.readBatch("send-zbc-batch", "f", content).map { it.amount } } finally { Typed.forget() }
        fun refused(content: ByteArray) = try { assertFailsWith<ToolError>(String(content)) { Commands.readBatch("send-zbc-batch", "f", content) }.also { assertEquals(2, it.code) }.text } finally { Typed.forget() }
        val line = "\"$to\",\"250\"\r\n".toByteArray()
        assertEquals(listOf(250L, 250L), read(mark + line + line))
        assertEquals(listOf(250L), read(mark + "# a comment\n".toByteArray() + line))
        assertTrue(refused(mark + mark + line).startsWith("f line 1: invalid recipient"))   // one mark, and only at the start of the file
        assertTrue(refused(line + mark + line).startsWith("f line 2: invalid recipient"))
        assertEquals("f line 1: expected recipient,amount (3 fields given)", refused("$to,\"1,000\"".toByteArray()))
        for (amount in listOf("\"\"", "\"", "\"5", "5\"", "\"\"5\"\"")) assertTrue(refused("$to,$amount".toByteArray()).startsWith("f line 1: amount must be a whole number"), amount)
    }

    /** A key with a blank in it is two fields, each too short to be known as a key: nothing of such a line is repeated, whatever is wrong with it. */
    @Test fun aKeyWithABlankInItIsNotRepeated() {
        val key = "3a7c".repeat(16)
        val words = "; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key"
        for ((command, form) in listOf("send-zbc-batch" to "recipient,amount", "transfer-token-batch" to "token_id,recipient,amount")) for (at in listOf(1, 16, 30, 32, 47, 63)) for (blank in listOf(" ", "\t", " \t ")) {
            val cut = key.take(at) + blank + key.drop(at)
            for (line in listOf(cut, "$to,$cut", "$cut,$to,5", "7,$to,$cut", "7,$cut,5")) {
                val e = assertFailsWith<ToolError> { Commands.readBatch(command, "f", "# x\n$line".toByteArray()) }
                Typed.forget()
                assertEquals("f line 2: expected $form$words", e.text, line.replace(key.take(at), "<first>"))
            }
        }
        // 49 hex characters in a row without the blank, and a good line all the same
        assertEquals(listOf(123456789L), Commands.readBatch("send-zbc-batch", "f", "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045 123456789".toByteArray()).map { it.amount })
        Typed.forget()
    }

    @Test fun aBatchsFeeTimesItsLines() {
        fun pay(lines: Int, fee: String, amount: String = "5") = withFile("$to,$amount\n".repeat(lines).toByteArray()) { run(listOf("send-zbc-batch", seed, it, "--fee", fee) + offline) }
        assertEquals(0, pay(2, "4611686018427387903").code)
        pay(2, "4611686018427387904").let { assertEquals(2 to "--fee 4611686018427387904 for each of the 2 lines of a transaction is more than 9223372036854775807, the most a fee can be: nothing was signed", it.code to it.error) }
        assertTrue("each of the 25 lines" in pay(60, "9223372036854775807").error)
        val rows = pay(26, "1", "9223372036854775807").json["transactions"] as JsonArray
        assertEquals(listOf(false, true), rows.map { "total_amount" in (it as JsonObject) })   // the first row's sum has no place in 64 bits
    }

    // ---- JSON is JSON (api.md 1) -----------------------------------------------------------------------

    private val halves = listOf("\\ud800", "\\udc00", "\\ud800x", "\\ud800\\n", "\\ud800\\ud800\\udc00", "\\udc00\\ud800", "a\\uDBFF")

    @Test fun halfOfASurrogatePairIsNoJson() {
        for (half in halves) for (text in listOf("\"$half\"", "{\"a\": 1, \"x\": \"$half\"}", "{\"$half\": 1}", "{\"x\": \"$half\", \"x\": 1}", "[[\"$half\"]]")) assertNull(JsonText.parse(text), text)
        assertEquals("\ud83d\ude00", JsonText.text(JsonText.parse("\"\\ud83d\\ude00\"")))
        assertEquals("\ud83d\ude00\\ud800", JsonText.text(JsonText.parse("\"\ud83d\ude00\\\\ud800\"")))   // a backslash and five letters
        for (bad in listOf(bytes(0xff), bytes(0xed, 0xa0, 0x80), bytes(0xc0, 0x80), bytes(0xe2, 0x82))) assertNull(JsonText.parse("\"a".toByteArray() + bad + "\"".toByteArray()))
    }

    /** All five places where the tool takes JSON: standard input, a node's answer, a --request file, the answer file of verify-wallet-notice and the notice in it. */
    @Test fun oneReaderForEveryJson() {
        val odd = halves.map { it.toByteArray() } + listOf(bytes(0xff), bytes(0xed, 0xa0, 0x80))
        val approver = "00000000" + hex(KeyPair.fromHex("33".repeat(32)).publicKey); val requester = hex(other.accountBytes)
        fun row(instruction: ByteArray) = "{\"id_str\": \"42\", \"status_name\": \"pending\", \"requester_address\": \"$requester\", \"approver_address\": \"$approver\", \"proposed_amount\": 1000, \"timeout\": 1700009999, \"instruction\": \"".toByteArray() + instruction + "\"}".toByteArray()
        val fund = { file: String -> run(listOf("fund-escrow-request", seed, "42", "--request", file) + offline) }
        assertEquals(0, withFile(row("pay".toByteArray()), fund).code)
        for (bad in odd) {
            val what = String(bad, Charsets.ISO_8859_1)
            for (command in listOf("\"recipient\":\"$to\",\"amount\":5" to listOf("send-zbc"), "\"x\":\"\"" to listOf("sign-message"))) {
                val text = "{\"sender_privkey\":\"$seed\",${command.first},\"message\":\"a".toByteArray() + bad + "b\"}".toByteArray()
                run(command.second + "--json-input" + offline, text).let { assertEquals(2 to "Invalid JSON input", it.code to it.error, what) }
            }
            withFile(row(bad), fund).let { assertEquals(2, it.code, what); assertTrue("holds no escrow request" in it.error, it.error) }
            StandIn { StandIn.Answer(200, "{\"signing_version\": 2, \"genesis_hash\": \"$ab\", \"unread\": \"".toByteArray() + bad + "\"}".toByteArray()) }.use { node ->
                assertEquals(3, assertFailsWith<ToolError>(what) { Client(node.url).signingRule() }.code)
            }
            withFile("{\"datasets\": [], \"x\": \"".toByteArray() + bad + "\"}".toByteArray()) { run(listOf("verify-wallet-notice", to, it)) }.let { assertEquals(10 to "refused", it.code to s(it.json, "verdict"), what) }
        }
        val me = KeyPair.fromHex(seed).address
        fun notice(value: String, height: String = "5") = Helpers.checkWalletNotice(json("{\"datasets\": [{\"property\": \"wallet.release\", \"setter\": \"$me\", \"height\": $height, \"value\": ${JsonText.dumps(JsonPrimitive(value))}}]}"), me, 1700000000)
        for (half in halves) assertEquals("the notice is not a JSON object", s(notice("{\"version\": \"1\", \"x\": \"$half\"}").second, "reason"))
        assertEquals("the notice's version is not a version", s(notice("{}").second, "reason"))
        // a row whose height is no whole number of 64 bits does not count
        for (height in listOf("9223372036854775808", "18446744073709551621", "-1", "5.0", "\"5\"", "true", "null")) assertEquals("none", notice("{}", height).first, height)
        assertEquals("refused", notice("{}", "9223372036854775807").first)
    }

    /** A line typed at a prompt is signed as it was typed or not at all: never with U+FFFD in the place of what could not be read. */
    @Test fun aTypedLineThatIsNoUtf8IsNotSigned() {
        fun typed(message: ByteArray) = run(listOf("sign-message", "--verbose", "--genesis", ab), "$seed\n".toByteArray() + message + "\n".toByteArray(), isTty = true)
        typed("a\u00e9b".toByteArray()).let { assertEquals(0, it.code, it.err); assertTrue("ignature" in it.out, it.out) }
        for (bad in listOf(bytes(0x61, 0xff, 0x62), bytes(0xed, 0xa0, 0x80), bytes(0x61, 0xc3))) typed(bad).let {
            assertEquals(2, it.code, it.out)
            assertTrue("a line of standard input is no UTF-8: nothing was signed" in it.err, it.err)
            assertFalse("ignature" in it.out, it.out)
        }
    }

    // ---- what the JSON says (cli-contract.md 1, 4) -----------------------------------------------------

    /** A key of which one character is written as an escape is known only from the text as it reads. It is repeated nowhere, whatever holds it. */
    @Test fun aKeyWrittenWithAnEscapeIsNotRepeated() {
        val key = "3a7c".repeat(16)
        val slip = key.take(20) + "\t" + key.drop(20)   // hex but for one character: a list's or an object's text would show it as \t
        for (secret in listOf(key, slip)) {
            val written = secret.map { "\\u%04x".format(it.code) }.joinToString("")
            for (at in listOf("\"amount\": \"$written\"", "\"amount\": [\"$written\"]", "\"$written\": 1", "\"escrow\": {\"$written\": 1}", "\"escrow\": {\"approver\": \"$written\"}", "\"fee\": \"$written\"",
                "\"fee\": [\"$written\"]", "\"fee\": {\"$written\": 1}", "\"timeout_seconds\": [\"$written\"]", "\"escrow\": {\"approver\": \"$to\", \"timeout\": [\"$written\"]}", "\"api_url\": \"$written\"", "\"offline\": \"$written\"")) {
                val ran = run(listOf("send-zbc", "--json-input") + offline, "{\"sender_privkey\": \"$seed\", \"recipient\": \"$to\", \"amount\": 5, $at}".toByteArray())
                val said = (ran.out + ran.err).lowercase()
                assertEquals(if ("api_url" in at && secret == slip) 0 else 2, ran.code, at.substringBefore(written))   // --offline looks at a URL only for a key in its place
                assertFalse(key.take(20) in said || key.drop(20) in said, "a key is repeated: " + at.substringBefore(written))
            }
        }
    }

    @Test fun aSetVariableThatIsNoUtf8IsNotAnUnsetOne() {
        // the runtime hands such a byte over as U+FFFD
        StandIn { r -> if ("node/info" in r.path) StandIn.Answer(200, "{\"signing_version\": 2, \"genesis_hash\": \"$ab\"}") else StandIn.Answer(404, "{}") }.use { node ->
            val pay = listOf("send-zbc", seed, to, "5", "--fee", "5", "--timestamp", "1700000000")
            assertEquals(2, run(pay + listOf("--api", node.url), env = mapOf("ZOOBC_GENESIS_HASH" to ab + "\ufffd")).code)
            for (api in listOf(node.url + "/\ufffd", "http://127.0.0.1\ufffd:1", "\ufffd")) run(pay, env = mapOf("ZBC_API" to api)).let { assertTrue(it.code == 2 || it.code == 3, it.out) }
            assertEquals(emptyList(), node.requests.toList())
        }
        assertEquals(2, run(listOf("send-zbc", "-", to, "5") + offline, env = mapOf("ZBC_KEY" to seed + "\ufffd")).code)
    }

    // ---- a length is never cut (commands.md 1, transactions/README.md) ---------------------------------

    @Test fun aLengthIsNeverCut() {
        // every field of every description that writes a length of one or two bytes, or a number narrower than its kind
        var places = 0
        for (def in Spec.commands) for (f in def.body) {
            val most = when (f.encoding) { "str8" -> 255; "str16", "hex16" -> 65535; else -> continue }
            val one = if (f.encoding == "hex16") "ab" else "a"
            val written = Body.encodeField(f, mapOf(f.from to one.repeat(most)), Body.Context())
            assertEquals(most, if (most == 255) written[0].toInt() and 0xff else Bytes.readLe32(written + ByteArray(4), 0).toInt() and 0xffff, "${def.command} ${f.name}")
            val e = assertFailsWith<ToolError>("${def.command} ${f.name}") { Body.encodeField(f, mapOf(f.from to one.repeat(most + 1)), Body.Context()) }
            assertEquals(2 to "${f.from} is longer than $most bytes", e.code to e.text)
            places++
        }
        assertTrue(places >= 4, "$places places")
        for ((encoding, most) in listOf("u8" to 255L, "u16le" to 65535L, "u32le" to 4294967295L)) {
            val f = FieldDef("n", encoding, "n")
            Body.encodeField(f, mapOf("n" to "$most"), Body.Context())
            assertEquals(2, assertFailsWith<ToolError>(encoding) { Body.encodeField(f, mapOf("n" to "${most + 1}"), Body.Context()) }.code)
        }
        // the library's own builders
        val key = ByteArray(32); val account = other.accountBytes
        assertEquals(2 + 65535 * 40 + 4, Commands.voucherCreateBody(5, 0, List(65535) { key to 1L }).size)
        for (cut in listOf<() -> Any>({ Commands.voucherCreateBody(5, 0, List(65536) { key to 1L }) }, { Commands.voucherCreateBody(1L shl 32, 0, listOf(key to 1L)) },
            { Commands.batchBody("send-zbc-batch", List(65536) { BatchAction(1, 0, ByteArray(0), 1) }) }, { Commands.batchBody("send-zbc-batch", listOf(BatchAction(1, 0, ByteArray(256), 1))) },
            { Commands.senderEntry(key, ByteArray(256), account) }, { Commands.senderEntry(key, account, ByteArray(256)) }, { Commands.groupConsentDigest("T", key, account, ByteArray(256), 1, 1) },
            { Commands.groupConsentDigest("T", key, account, account, 1L shl 32, 1) }, { Commands.groupConsentDigest("T", key, account, account, 1, -1) },
            { Custom.storedFileOwnerRoot(key, ByteArray(256), ByteArray(0)) }, { Custom.storedFileManifestRoot(1L shl 32, 1, key) })) assertEquals(2, assertFailsWith<ToolError> { cut() }.code)
        // through the command line: 65536 bytes in hex do not fit into one argument, so they come through --json-input
        fun signed(command: String, fields: Map<String, String>) = run(listOf(command, "--json-input") + offline, JsonText.dumps(JsonObject((mapOf("sender_privkey" to seed) + fields).mapValues { JsonPrimitive(it.value) })).toByteArray())
        val vectors = json(File(System.getProperty("zbc.vectors") ?: "../spec/vectors", "transactions-all.json").readText())["vectors"] as JsonArray
        for ((command, field) in listOf("issue-token" to "symbol", "issue-token" to "name", "app-create" to "params_hex", "app-move" to "move_hex")) {
            val given = vectors.map { it as JsonObject }.first { s(it, "command") == command }["params"] as JsonObject
            fun with(size: Int) = signed(command, given.mapValues { s(given, it.key) } - "sender_privkey" + (field to (if (field.endsWith("hex")) "ab" else "a").repeat(size)))
            with(65535).let { assertEquals(0, it.code, "$command $field: ${it.out.take(200)}") }
            with(65536).let { assertEquals(2 to "$field is longer than 65535 bytes", it.code to it.error) }
        }
    }

    // ---- what a node's answer holds, through the library ------------------------------------------------

    /** Values a node never writes in the place of a whole number of 64 bits. */
    private val noWhole = listOf("5.0", "1.5", "1e2", "\"5\"", "true", "null", "[]", "{}", "9223372036854775808", "18446744073709551621", "-9223372036854775809")

    private fun <T> answering(answer: String, use: (Client) -> T): T = StandIn { StandIn.Answer(200, answer) }.use { use(Client(it.url)) }

    @Test fun theLatestBlockIsSignedAsNamedOrNotAtAll() {
        for ((height, want) in listOf("0" to 0, "100" to 100, "4294967295" to -1)) assertEquals(want, answering("{\"block_hash\": \"$ab\", \"height\": $height}") { it.latestBlock() }.height)
        assertEquals(ab, hex(answering("{\"block_hash\": \"\", \"hash\": \"$ab\", \"height\": 5}") { it.latestBlock() }.hash))
        val bad = noWhole.map { "{\"block_hash\": \"$ab\", \"height\": $it}" } + listOf("4294967296", "-1").map { "{\"block_hash\": \"$ab\", \"height\": $it}" } +
            listOf("{\"block_hash\": \"$ab\"}", "[]", "\"x\"", "null", "{\"height\": 5}", "{\"block_hash\": 5, \"hash\": \"$ab\", \"height\": 5}", "{\"block_hash\": 0, \"hash\": \"$ab\", \"height\": 5}", "{\"block_hash\": false, \"hash\": \"$ab\", \"height\": 5}", "{\"block_hash\": [], \"hash\": \"$ab\", \"height\": 5}", "{\"block_hash\": [\"$ab\"], \"height\": 5}", "{\"block_hash\": \"${ab.drop(2)}\", \"height\": 5}")
        for (answer in bad) answering(answer) { client ->
            val e = assertFailsWith<ToolError>(answer) { client.latestBlock() }
            assertEquals(1 to "Failed to fetch latest block from ${client.api}", e.code to e.text, answer)
        }
    }

    @Test fun aVoucherOfAnotherKindIsNoAnswer() {
        val key = ByteArray(32)
        val whole = linkedMapOf("create_tx_id" to "\"-5\"", "status" to "\"open\"", "why_not" to "\"\"", "claimable" to "true", "blocks_left" to "100", "amount" to "10000000", "claim_yield" to "9000000")
        fun ask(row: Map<String, String>, id: String = "") = answering("{\"vouchers\": [{${row.entries.joinToString { "\"${it.key}\": ${it.value}" }}}]}") { Commands.openVouchers(it, key, id) }
        assertEquals(1, ask(whole).size)
        assertEquals(6, assertFailsWith<ToolError> { ask(whole + ("create_tx_id" to "\"07\""), "7") }.code)   // compared as a text
        val bad = listOf("status", "why_not", "create_tx_id").flatMap { k -> listOf("5", "true", "null", "[]").map { k to it } } + listOf("0", "1", "\"true\"", "null").map { "claimable" to it } +
            listOf("blocks_left", "amount", "claim_yield").flatMap { k -> noWhole.map { k to it } } + listOf("\"\"", "\"abc\"", "\"5 \"", "\"1.5\"", "\"9223372036854775808\"").map { "create_tx_id" to it }
        for ((name, value) in bad) for (id in listOf("", "8")) {   // also a voucher that --create-tx-id passes over
            val e = assertFailsWith<ToolError>("$name $value") { ask(whole + (name to value), id) }
            assertEquals(1 to "the node's answer about the voucher is not the expected JSON", e.code to e.text, "$name $value")
        }
        assertEquals(1, assertFailsWith<ToolError> { ask(whole - "create_tx_id") }.code)
        for (value in noWhole + "-1") assertEquals(1, assertFailsWith<ToolError>(value) { Commands.namedFee(json("{\"claim_declare_fee\": $value, \"claim_allowance\": 5}"), listOf("claim_declare_fee", "claim_allowance"), "voucher") }.code)
        assertEquals(5L, Commands.namedFee(json("{\"claim_allowance\": 5}"), listOf("claim_declare_fee", "claim_allowance"), "voucher"))
    }

    @Test fun aListOfAnotherKindIsNoAnswer() {
        val sender = KeyPair.fromHex(seed); val words = "the node's answer about the list is not the expected JSON"
        fun holder(answer: String) = answering(answer) { Commands.listHolder(emptyMap(), sender, "", it) }
        assertEquals(hex(sender.accountBytes), hex(holder("{}")))
        assertEquals(255, holder("{\"list_holder\": \"${"ab".repeat(255)}\"}").size)
        for (bad in listOf("\"\"", "\"${"ab".repeat(256)}\"", "\"abc\"", "\"zz\"", "5", "null", "true", "[]")) assertEquals(1 to words, assertFailsWith<ToolError>(bad) { holder("{\"list_holder\": $bad}") }.let { it.code to it.text })
        withFile("$to\n".toByteArray()) { file ->
            for ((command, member, names) in listOf(Triple("sender-list-show", "entries", listOf("list", "entry")), Triple("block-show", "lines", listOf("action", "kind", "who")))) for (test in listOf(emptyList(), listOf("--test", file))) {
                fun show(answer: String) = StandIn { StandIn.Answer(200, answer) }.use { run(listOf(command, to, "--genesis", ab, "--api", it.url) + test) }
                val named = "\"holder\": \"${hex(other.accountBytes)}\""
                for (good in listOf("{$named}", "{$named, \"$member\": null}", "{$named, \"$member\": []}", "{$named, \"$member\": [{}]}")) assertEquals(0, show(good).code, "$command $good")
                for (bad in listOf("5", "\"x\"", "{}", "true", "[5]", "[\"x\"]", "[null]", "[[]]") + names.flatMap { n -> listOf("5", "null", "[]").map { "[{}, {\"$n\": $it}]" } })
                    show("{$named, \"$member\": $bad}").let { assertEquals(1 to words, it.code to it.error, "$command $bad") }
                if (test.isNotEmpty()) for (bad in listOf("{}", "{\"holder\": 5}", "{\"holder\": \"\"}", "{\"holder\": \"${"ab".repeat(256)}\"}")) show(bad).let { assertEquals(1 to words, it.code to it.error, "$command $bad") }
            }
        }
    }

    @Test fun anAllowanceOrARequestOfAnotherKindIsNotSigned() {
        val giver = hex(other.accountBytes); val approver = "00000000" + hex(KeyPair.fromHex("33".repeat(32)).publicKey)
        val posted = java.util.Collections.synchronizedList(ArrayList<String>())
        var answer = ""
        StandIn { r -> if (r.method == "POST") posted.add(String(r.body)); StandIn.Answer(200, answer) }.use { node ->
            fun ask(command: String, row: Map<String, String>, wrap: Boolean): Ran {
                val o = "{${row.entries.joinToString { "\"${it.key}\": ${it.value}" }}}"
                answer = if (wrap) "{\"escrow_requests\": [$o]}" else o
                return run(listOf(command, seed, "42", "--genesis", ab, "--timestamp", "1700000000", "--api", node.url) + if (wrap) listOf("--fee", "5") else emptyList())
            }
            val allowance = linkedMapOf("giver" to "\"$giver\"", "can_reply" to "true", "left" to "90000000", "replies_left" to "2", "reply_minimum_fee" to "2500000")
            ask("allowance-reply", allowance, false); assertEquals(1, posted.size); posted.clear()
            val odd = noWhole.flatMap { listOf("left" to it, "replies_left" to it, "reply_minimum_fee" to it) } + listOf("reply_minimum_fee" to "-1", "can_reply" to "1", "can_reply" to "\"true\"", "why_not" to "5", "giver" to "5", "giver" to "\"\"", "giver" to "\"abc\"")
            for ((name, value) in odd) ask("allowance-reply", allowance + (name to value), false).let { assertEquals(1 to "the node's answer about the allowance is not the expected JSON", it.code to it.error, "$name $value") }
            assertEquals(1, ask("allowance-reply", (allowance - "giver") + ("can_reply" to "false"), false).code)   // the giver before can_reply
            assertEquals(6, ask("allowance-reply", allowance + ("can_reply" to "false"), false).code)
            val request = linkedMapOf("id_str" to "\"42\"", "status_name" to "\"pending\"", "requester_address" to "\"$giver\"", "approver_address" to "\"$approver\"", "proposed_amount" to "1000", "commission" to "0", "timeout" to "1700009999", "instruction" to "\"x\"")
            assertEquals(0, posted.size)
            ask("fund-escrow-request", request, true); assertEquals(1, posted.size); posted.clear()
            for ((name, value) in noWhole.flatMap { listOf("proposed_amount" to it, "commission" to it, "timeout" to it) } + listOf("proposed_amount" to "0", "commission" to "-1", "timeout" to "-1", "instruction" to "5", "instruction_hex" to "\"ff\"", "instruction_hex" to "\"abc\"",
                "instruction_hex" to "5", "requester_address" to "5", "requester_address" to "\"zz\"", "approver_address" to "\"\"", "status_name" to "5")) ask("fund-escrow-request", request + (name to value), true)
                .let { assertEquals(1 to "the node's escrow request 42 is incomplete", it.code to it.error, "$name $value") }
            assertEquals(emptyList(), posted.toList())
        }
    }

    /** api.md 1: a coding this tool cannot undo leaves a body whose length means nothing; and a request that got no answer is not made again. */
    @Test fun aTransferEncodingThatCannotBeReadIsNoAnswer() {
        val info = "{\"signing_version\": 2, \"genesis_hash\": \"$ab\"}"
        val chunked = "%x\r\n%s\r\n0\r\n\r\n".format(info.length, info)
        fun ask(vararg headers: String) = StandIn { StandIn.Answer(200, chunked, headers.toList()) }.use { node ->
            try { hex(Client(node.url).signingRule().genesisHash) } catch (e: ToolError) { "exit ${e.code}, ${node.requests.size} request" }
        }
        assertEquals(ab, ask("Transfer-Encoding: Chunked"))
        for (coding in listOf(arrayOf("Transfer-Encoding: gzip, chunked"), arrayOf("Transfer-Encoding: gzip"), arrayOf("Transfer-Encoding: gzip", "Transfer-Encoding: chunked"))) assertEquals("exit 3, 1 request", ask(*coding), coding.toList().toString())
    }

    @Test fun theTimeOfARefusedCreation() {
        assertEquals("2023-11-14 23:13:20 UTC", Cli.refusedUntil(1700000000))
        assertEquals("9999-12-31 23:59:59 UTC", Cli.refusedUntil(253402300799 - 3600))
        for (far in listOf(Long.MAX_VALUE, Long.MAX_VALUE - 3600, 1L shl 60)) assertNull(Cli.refusedUntil(far))   // no calendar holds it: the answer goes without the date
    }

    // ---- a key at a terminal (cli-contract.md 1) --------------------------------------------------------

    /** A run of the tool at a terminal of its own, made by script(1) of util-linux: only Linux has it. */
    private inner class AtATerminal(command: String, env: Map<String, String> = emptyMap()) {
        val shown = StringBuffer()
        val process: Process = ProcessBuilder("script", "-qec", command, "/dev/null").redirectErrorStream(true).also { it.environment().putAll(env + mapOf("SHELL" to "/bin/sh")) }.start()
        private val reader = kotlin.concurrent.thread(isDaemon = true) {
            val buf = ByteArray(4096)
            try { while (true) { val n = process.inputStream.read(buf); if (n < 0) break; shown.append(String(buf, 0, n, Charsets.UTF_8)) } } catch (e: java.io.IOException) { /* it ended */ }
        }
        fun until(what: String) { val end = System.nanoTime() + 60_000_000_000; while (what !in shown) { if (System.nanoTime() > end) throw AssertionError("'$what' was never shown"); Thread.sleep(20) } }
        fun type(text: String) { process.outputStream.write(text.toByteArray()); process.outputStream.flush() }
        fun end(): String { assertTrue(process.waitFor(60, TimeUnit.SECONDS), "it does not end"); reader.join(5000); return shown.toString() }
    }

    private val tool = "'${System.getProperty("java.home")}/bin/java' -cp '${System.getProperty("java.class.path")}' foundation.zoobc.zbc.cli.MainKt"
    private val linux = System.getProperty("os.name") == "Linux"

    @Test fun aKeyTypedAtATerminalIsNotShown() {
        if (!linux) return
        val key = "3a7c".repeat(16); val qr = "ZBCV1:ABABABAB:" + key.uppercase()
        val end = "--genesis $ab --timestamp 1700000000 --offline"
        val folder = Files.createTempDirectory("zbc-tty").toFile()
        try {
            // '-' for a key, with standard output at the terminal and in a file (where the runtime has no console), and for a voucher's QR text
            for ((command, prompt, typed) in listOf(Triple("$tool remove-node $seed - $end", ": ", key), Triple("$tool remove-node $seed - $end > '$folder/out'", ": ", key),
                Triple("$tool voucher-claim - $to $end > '$folder/out'", ": ", qr))) {
                val t = AtATerminal("$command; echo; stty -a")
                t.until(prompt); t.type(typed + "\n")
                val shown = t.end()
                assertFalse(key in shown.lowercase(), "a key was shown while it was typed")
                assertTrue(Regex("(?<!-)\\becho\\b").containsMatchIn(shown.substringAfterLast("speed")), "the terminal does not show what is typed any more")
            }
            // the prompts of --verbose: every field of voucher-claim, the QR text among them
            val t = AtATerminal("$tool voucher-claim --verbose $end; stty -a")
            t.until(": "); t.type("$qr\n"); t.until("the account that receives: "); t.type("$to\n")
            val shown = t.end()
            assertFalse(key in shown.lowercase(), "a voucher was shown while it was typed")
        } finally { folder.deleteRecursively() }
    }

    /** Interrupted at the prompt, by the terminal's own key and by a request to end: the terminal shows again what is typed. */
    @Test fun anInterruptGivesTheTerminalBack() {
        if (!linux) return
        val folder = Files.createTempDirectory("zbc-tty").toFile()
        try {
            for (how in listOf("key", "term")) {
                val run = "remove-node $seed - --genesis $ab --offline > \"$folder/out\""
                val t = AtATerminal("trap : INT; sh -c 'echo \$\$ > \"$folder/pid\"; exec ${tool.replace("'", "\"")} $run'; stty -a")
                t.until(": ")
                if (how == "key") t.type("\u0003") else ProcessBuilder("kill", File(folder, "pid").readText().trim()).start().waitFor()
                val shown = t.end()
                assertTrue(Regex("(?<!-)\\becho\\b").containsMatchIn(shown.substringAfterLast("speed")), "$how: the terminal is left showing nothing of what is typed: $shown")
            }
        } finally { folder.deleteRecursively() }
    }
}
