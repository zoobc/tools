// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.math.BigInteger

/** One transaction's parts. [fee]: what is paid when the caller gave no fee; null = the default fee. */
class Built @JvmOverloads constructor(val type: Int, var recipient: ByteArray, var body: ByteArray, val extra: MutableMap<String, JsonElement> = linkedMapOf(),
                                      var escrow: Escrow? = null, val fee: Long? = null,
                                      /** The default fee is paid so many times (one per line, payment or voucher). */
                                      val feeTimes: Int = 1)

/** One line of a batch file: a payment, or a token transfer. */
class BatchAction(val line: Int, val token: Long, val recipient: ByteArray, val amount: Long)

/**
 * The commands of spec/commands.md whose body, recipient or answer a table row cannot say.
 *
 * [build] makes one transaction's parts; what a node has to say first is asked through the Client given, and offline (no
 * Client) nothing is asked. The refusals are those of the C++ tools, with their words.
 */
object Commands {
    const val SETUP_ACCOUNT_DATASET = 3; const val REMOVE_ACCOUNT_DATASET = 259

    // ---- what several commands share -----------------------------------------------------------------

    /** The typed account of an address in any form; a node's name and anything else are a usage error. */
    internal fun account(text: String, chain: String, refusal: String, role: String = ""): ByteArray =
        try { Address.parseAccount(text, chain, role).bytes } catch (e: NodeAccountError) { throw ToolError.usage(e.message ?: "") }
        catch (e: IllegalArgumentException) { throw ToolError.usage(refusal) }

    private fun whole(text: String, name: String, least: Long = 0, most: Long = Long.MAX_VALUE): Long {
        val n = Body.parseInteger(text, "int64", name)
        if (text.startsWith("-") && least >= 0) throw ToolError.usage("$name must not be negative, got: $text")   // the minus, not the value: -0 too (cli-contract.md 7)
        if (n < least || n > most) throw ToolError.usage("$name must be between $least and $most")
        return n
    }

    private fun str8(b: ByteArray) = Bytes.str8(b)
    private fun str16(b: ByteArray) = Bytes.str16(b)
    /** The number of a body's entries, in two bytes: refused when it does not fit, never cut. */
    private fun count16(n: Int, what: String): ByteArray { if (n > 65535) throw ToolError.usage("$n $what do not fit into one transaction"); return Bytes.le16(n) }
    private fun str32(b: ByteArray) = Bytes.le32(b.size) + b
    private fun printable(s: String) = s.all { it.code in 0x20..0x7e }
    private fun hex(b: ByteArray) = Encoding.bytesToHex(b)
    private fun s(text: String) = JsonPrimitive(text)

    internal fun needGenesis(ctx: SigningContext, words: String): ByteArray {
        if (ctx.version != 2 || ctx.genesisHash.size != 32) throw ToolError.usage(words)
        return ctx.genesisHash
    }

    // ---- small checks of generic commands (spec/commands.md 1) -----------------------------------------

    private fun big(text: String?): BigInteger = if (text.isNullOrEmpty() || !Body.digitsOnly(text, true)) BigInteger.ZERO else BigInteger(text)

    /** What a row does not say: an order's expiry lies ahead, an on-chain path begins with /, a spending limit has its window. */
    @JvmStatic fun checkValues(command: String, params: Map<String, String>, timestamp: Long) {
        if (command in listOf("swap-create", "order-place", "place-stop-order")) {
            val expiry = big(params["expiry"])
            val market = command == "order-place" && big(params["flags"]).testBit(0)   // a market order never rests: its expiry does nothing
            if (expiry.signum() != 0 && expiry <= BigInteger.valueOf(timestamp) && !market)
                throw ToolError.usage("expiry $expiry is not after the transaction's time $timestamp: it is a Unix time in seconds (for example now + 3600), 0 = until cancelled")
        }
        if (command in listOf("dfs-create-file", "dfs-update-file", "dfs-delete-file") && !(params["path"] ?: "").startsWith("/")) throw ToolError.usage("path must start with /")
        if (command == "set-member-permissions" && big(params["spend_limit"]).signum() > 0 && big(params["period_blocks"]).signum() == 0)
            throw ToolError.usage("period_blocks is required with a spend_limit")
    }

    // ---- what a node's answer holds (the preface of spec/commands.md) ----------------------------------

    internal fun noAnswer(about: String) = ToolError(ExitCode.INTERNAL, "the node's answer about the $about is not the expected JSON")

    private val TEXT: (JsonElement) -> Boolean = { JsonText.text(it) != null }
    private val WHOLE: (JsonElement) -> Boolean = { JsonText.whole64(it) != null }
    private val YES_NO: (JsonElement) -> Boolean = { JsonText.isBool(it) }

    /**
     * The object [row] when the members of it that are there are of the kinds the node writes: a text, a whole number of 64 bits, true
     * or false; null when it is none. What a command signs is read from an answer only then.
     */
    private fun ofKinds(row: JsonElement?, vararg kinds: Pair<String, (JsonElement) -> Boolean>): JsonObject? =
        (row as? JsonObject)?.takeIf { o -> kinds.all { (name, fits) -> o[name]?.let(fits) ?: true } }

    /**
     * The fee a node names for a claim (4.2) or a reply (5): the first of [members] its answer holds, a JSON integer from 0 to
     * 2^63 - 1, signed as it is named. Anything else is no answer, and nothing is signed with it.
     */
    @JvmStatic fun namedFee(answer: JsonObject, members: List<String>, about: String): Long =
        JsonText.whole64(members.firstOrNull { it in answer }?.let { answer[it] })?.takeIf { it >= 0 } ?: throw noAnswer(about)

    /** The rows of one page of a list (12.4): objects whose [texts], where they are there, are texts; null, or not there, is no rows. */
    internal fun answeredRows(page: JsonObject, name: String, texts: List<String>): List<JsonObject> {
        val rows = page[name]
        if (rows == null || rows is JsonNull) return emptyList()
        return (rows as? JsonArray ?: throw noAnswer("list")).map { ofKinds(it, *texts.map { t -> t to TEXT }.toTypedArray()) ?: throw noAnswer("list") }
    }

    /** The account an answer names as the holder of a list, in hex: 1 to 255 bytes. An entry made for another holder does nothing and looks as if it did. */
    internal fun answeredHolder(answer: JsonObject, name: String): ByteArray {
        val holder = JsonText.text(answer[name])
        if (holder.isNullOrEmpty() || !Encoding.isHex(holder) || holder.length > 510) throw noAnswer("list")
        return Encoding.hexToBytes(holder)
    }

    // ---- batches from a file (3) -----------------------------------------------------------------------

    @JvmField val BATCH_MAX = mapOf("send-zbc-batch" to 25, "transfer-token-batch" to 32)
    const val BATCH_MAX_LINES = 10000

    /** A spreadsheet puts double quotes around a field: one pair is taken off. */
    private fun unquoted(field: String) = if (field.length > 1 && field.first() == '"' && field.last() == '"') field.substring(1, field.length - 1) else field

    /**
     * A blank parts two fields: a private key with a blank in it (pasted from a wrapped line) is two of them, each too short to be
     * known as one. True when the line holds a run of 48 or more hex characters that only its blanks and tabs break.
     */
    private fun blankBreaksAKey(line: String) = Typed.longestHexRun(line.filter { it != ' ' && it != '\t' }) > Typed.longestHexRun(line)

    /**
     * Every line of the file, checked: a bad line is a usage error that names it, and nothing is sent. A line counts as typed:
     * what may be a key in it, in whatever column, is not repeated. A list saved by a spreadsheet is read as it is: the byte-order
     * mark at the start of the file and one pair of double quotes around a field are taken off.
     */
    @JvmStatic @JvmOverloads fun readBatch(command: String, name: String, content: ByteArray, chain: String = ""): List<BatchAction> {
        val tokens = command == "transfer-token-batch"
        val form = "expected " + if (tokens) "token_id,recipient,amount" else "recipient,amount"
        val acts = ArrayList<BatchAction>()
        val marked = content.size >= 3 && content[0] == 0xef.toByte() && content[1] == 0xbb.toByte() && content[2] == 0xbf.toByte()
        val text = if (marked) String(content, 3, content.size - 3, Charsets.UTF_8) else String(content, Charsets.UTF_8)
        var n = 0
        for (raw in text.split("\n")) {
            n++
            val line = raw.removeSuffix("\r").trimStart(' ', '\t')
            if (line.isEmpty() || line[0] == '#') continue
            Typed.note(line)
            val f = line.split(',', '\t', ' ').filter { it.isNotEmpty() }.map { unquoted(it) }
            try {
                if (f.size != (if (tokens) 3 else 2)) throw ToolError.usage("$form (${f.size} fields given)")
                val token = if (tokens) Body.parseInteger(f[0], "int64", "token_id") else 0L
                if (tokens && token == 0L) throw ToolError.usage("token_id 0 is ZBC: use send-zbc-batch")
                val to = if (tokens) f[1] else f[0]
                val recipient = account(to, chain, "invalid recipient $to", "recipient")
                val amount = whole(f.last(), "amount")
                if (amount <= 0) throw ToolError.usage("amount must be > 0")
                acts.add(BatchAction(n, token, recipient, amount))
            } catch (e: ToolError) {   // asked only here: a good line is never refused for its run
                val why = if (blankBreaksAKey(line)) "$form; nothing of the line is repeated: without its blanks it holds 48 or more hex characters in a row, which may be a private key"
                          else Typed.without(e.text)
                throw ToolError.usage("$name line $n: $why")
            }
            if (acts.size > BATCH_MAX_LINES) throw ToolError.usage("$name: more than $BATCH_MAX_LINES lines; split the file")
        }
        if (acts.isEmpty()) throw ToolError.usage("$name: no ${if (tokens) "transfers" else "payments"} in the file")
        return acts
    }

    @JvmStatic fun batchBody(command: String, acts: List<BatchAction>): ByteArray {
        var out = count16(acts.size, "lines")
        for (a in acts) out += (if (command == "transfer-token-batch") Bytes.le64(a.token) else ByteArray(0)) + str8(a.recipient) + Bytes.le64(a.amount)
        return out
    }

    // ---- vouchers (4) ---------------------------------------------------------------------------------

    const val VOUCHER_MIN_AMOUNT = 10000000L
    const val VOUCHER_CREATE = 63; const val VOUCHER_CLAIM = 64

    /** A voucher's QR text. Whoever holds it can claim the voucher: it is a private key. */
    @JvmStatic fun voucherQr(genesisHash: ByteArray, seed: ByteArray): String = "ZBCV1:${hex(genesisHash.copyOf(4))}:${hex(seed)}".uppercase()

    /** Pair(the first 8 hex digits of the voucher's chain, the claim key's seed); a usage error that repeats nothing of the text. */
    @JvmStatic fun parseVoucherQr(text: String): Pair<String, ByteArray> {
        val m = Regex("zbcv1:([0-9a-f]{8}):([0-9a-f]{64})").matchEntire(text.lowercase()) ?: throw ToolError.usage("not a voucher's QR text (ZBCV1:<8 hex>:<64 hex>)")
        return m.groupValues[1] to Encoding.hexToBytes(m.groupValues[2])
    }

    /** [entries]: each voucher's claim key (32 bytes, public) and amount. */
    @JvmStatic fun voucherCreateBody(lifetimeBlocks: Long, tokenId: Long, entries: List<Pair<ByteArray, Long>>): ByteArray {
        var out = Bytes.u32(lifetimeBlocks, "lifetime_blocks") + count16(entries.size, "vouchers") + (if (tokenId != 0L) Bytes.le64(tokenId) else ByteArray(0))
        for ((key, amount) in entries) out += key + Bytes.le64(amount)
        return out
    }

    @JvmStatic fun checkVoucherAmount(amount: Long, tokenId: Long) {
        if (tokenId != 0L && amount <= 0) throw ToolError.usage("amount: a token voucher holds at least one step of its token")
        if (tokenId == 0L && amount < VOUCHER_MIN_AMOUNT) throw ToolError.usage("amount: a voucher holds at least $VOUCHER_MIN_AMOUNT units (0.1 ZBC)")
    }

    /** The vouchers under a claim key a claim can be sent for now, in the node's order (open ones come first). */
    @JvmStatic @JvmOverloads fun openVouchers(client: Client, claimKey: ByteArray, createTxId: String = ""): List<JsonObject> {
        val found = ArrayList<JsonObject>()
        var why = ""; var listed = 0; var cursor = ""
        for (page in 0 until 100) {
            val (status, j) = client.getJson("/api/v1/vouchers/${hex(claimKey)}?limit=1000${if (cursor.isNotEmpty()) "&cursor=$cursor" else ""}")
            if (status == 404) throw ToolError(ExitCode.NOT_FOUND, "no voucher is held under this claim key (never made, or finished and forgotten)")
            if (status != 200) throw ToolError(if (status >= 500) ExitCode.NODE_BUSY else ExitCode.REJECTED, "the node answered HTTP $status for the voucher")
            val vouchers = (j as? JsonObject)?.get("vouchers") as? JsonArray ?: throw noAnswer("voucher")
            var pastOpen = false
            for (item in vouchers) {
                val c = ofKinds(item, "create_tx_id" to TEXT, "status" to TEXT, "why_not" to TEXT, "claimable" to YES_NO, "blocks_left" to WHOLE, "amount" to WHOLE, "claim_yield" to WHOLE)
                    ?: throw noAnswer("voucher")
                val created = JsonText.text(c["create_tx_id"]) ?: ""   // it is signed, so it is a whole number of 64 bits
                try { Body.parseInteger(created, "int64", "create_tx_id") } catch (e: ToolError) { throw noAnswer("voucher") }
                listed++
                if (!(JsonText.text(c["status"]) == "open" && (JsonText.whole64(c["blocks_left"]) ?: 0) > 0)) pastOpen = true
                if (createTxId.isNotEmpty() && created != createTxId) continue
                if (JsonText.isTrue(c["claimable"])) found.add(c)
                else if (why.isEmpty()) why = listOf(c["why_not"], c["status"]).firstOrNull { JsonText.given(it) }?.let { JsonText.words(it) } ?: "not claimable"
            }
            val next = JsonText.text(j["next_cursor"])
            if (next == null || (if (createTxId.isNotEmpty()) found.isNotEmpty() else pastOpen)) break
            cursor = next
            if (!cursor.all { it in '0'..'9' || it in 'a'..'f' || it == '.' || it == '-' }) throw ToolError(ExitCode.INTERNAL, "the node's page cursor is not the expected text")
        }
        if (found.isEmpty()) {
            if (createTxId.isNotEmpty()) throw ToolError(ExitCode.REJECTED, "the voucher cannot be claimed now: " + why.ifEmpty { "no voucher of that creation under this key" })
            throw ToolError(ExitCode.REJECTED, "no voucher under this claim key can be claimed now ($listed listed${if (why.isNotEmpty()) "; the first: $why" else ""})")
        }
        return found
    }

    // ---- sender lists and blocking lines (10, 11) ------------------------------------------------------

    /** The hash that stands for [sender] on the lists of [holder], on one chain only. */
    @JvmStatic fun senderEntry(genesisHash: ByteArray, holder: ByteArray, sender: ByteArray): ByteArray =
        Encoding.sha3("ZBC-SENDERS-1".toByteArray(), genesisHash, str8(holder), str8(sender))

    const val ENTRY_NEEDS_CHAIN = "an entry is bound to one chain: it needs its genesis (a node, or --genesis <hex>)"
    private fun isEntry(text: String) = text.length == 64 && text.all { it in '0'..'9' || it in 'a'..'f' }

    /** Whose list the key writes: --holder, else the node's answer for the key's account (its group for a member), else its own. */
    @JvmStatic fun listHolder(v: Map<String, String>, sender: KeyPair, chain: String, client: Client?): ByteArray {
        v["--holder"]?.let { return account(it, chain, "--holder is not an address") }
        if (client == null) return sender.accountBytes
        val me = hex(sender.accountBytes)
        val answer = client.getOrThrow("/api/v1/sender-list/entry?holder=$me&sender=$me")
        return if ("list_holder" in answer) answeredHolder(answer, "list_holder") else sender.accountBytes
    }

    private fun senderList(command: String, v: Map<String, String>, sender: KeyPair, ctx: SigningContext, chain: String, client: Client?): Built {
        if (command == "sender-list-mode") {
            val mode = v["mode"] ?: ""
            if (mode !in listOf("accept", "refuse", "off")) throw ToolError.usage("the mode is accept, refuse or off")
            val off = mode == "off"
            val body = str32("senders:mode".toByteArray()) + str32(if (off) ByteArray(0) else mode.toByteArray())
            return Built(if (off) REMOVE_ACCOUNT_DATASET else SETUP_ACCOUNT_DATASET, ByteArray(0), body, linkedMapOf("property" to s("senders:mode"), "mode" to s(mode)))
        }
        val which = v["list"] ?: ""; val who = v["sender"] ?: ""
        if (which != "accept" && which != "refuse") throw ToolError.usage("the list is accept or refuse")
        val extra = linkedMapOf<String, JsonElement>("list" to s(which))
        val entry: String
        if (command == "sender-list-remove" && isEntry(who)) entry = who
        else {
            val account = account(who, chain, "not an address (any format the chain holds), nor a 64-hex entry: $who")
            val holder = listHolder(v, sender, chain, client)
            entry = hex(senderEntry(needGenesis(ctx, ENTRY_NEEDS_CHAIN), holder, account))
            extra["holder"] = s(hex(holder))
        }
        val prop = "senders:$which:$entry"
        extra["entry"] = s(entry); extra["property"] = s(prop)
        return Built(if (command == "sender-list-add") SETUP_ACCOUNT_DATASET else REMOVE_ACCOUNT_DATASET, ByteArray(0), str32(prop.toByteArray()) + str32(ByteArray(0)), extra)
    }

    @JvmField val BLOCK_KINDS = listOf("everything", "funds", "tokens", "messages", "games", "trading", "records", "escrows", "requests", "nodes", "bridge", "governance")
    const val BLOCK_MAX_LINES = 32
    const val SET_BLOCK_LINES = 66

    private class BlockLine(val op: Int, val kind: Int, val code: Int, val entry: ByteArray)

    private fun blockLines(command: String, v: Map<String, String>, sender: KeyPair, ctx: SigningContext, chain: String, client: Client?): Built {
        val setting = command == "block-set"
        var holder: ByteArray? = null
        val lines = ArrayList<BlockLine>()
        val about = ArrayList<JsonElement>()
        for (part in (v["lines"] ?: "").split(",")) {
            var w = part.trim().split(Regex("\\s+")).filter { it.isNotEmpty() }
            if (w.isEmpty()) continue
            val op: Int; val opName: String
            if (setting) {
                if (w.size != 3 || (w[0] != "block" && w[0] != "allow")) throw ToolError.usage("a line is \"block|allow <kind|everything> <everybody|me|address>\": $part")
                op = if (w[0] == "block") 1 else 2; opName = w[0]
                w = w.drop(1)
            } else {
                if (w.size != 2) throw ToolError.usage("a removal is \"<kind|everything> <everybody|me|address|64-hex entry>\": $part")
                op = 0; opName = "remove"
            }
            val kindName = w[0]; val who = w[1]
            if (kindName !in BLOCK_KINDS)
                throw ToolError.usage("the kind is everything, funds, tokens, messages, games, trading, records, escrows, requests, nodes, bridge or governance: $kindName")
            var code = 2; var entry = ByteArray(0); var text = ""
            if (who == "everybody") { code = 0; text = "*" }
            else if (who == "me") { code = 1; text = "me" }
            else if (!setting && isEntry(who)) entry = Encoding.hexToBytes(who)
            else {
                val account = account(who, chain, "not everybody, me, an address (any format the chain holds)${if (setting) "" else " nor a 64-hex entry"}: $who")
                val h = holder ?: listHolder(v, sender, chain, client).also { holder = it }
                entry = senderEntry(needGenesis(ctx, ENTRY_NEEDS_CHAIN), h, account)
            }
            about.add(JsonObject(linkedMapOf("op" to s(opName), "kind" to s(kindName), "property" to s("block:$kindName:${text.ifEmpty { hex(entry) }}"))))
            lines.add(BlockLine(op, BLOCK_KINDS.indexOf(kindName), code, entry))
        }
        fun refuse(why: String) = ToolError.usage("SetBlockLines: $why (rule block_lines)")
        if (lines.size !in 1..BLOCK_MAX_LINES) throw refuse("a body carries 1 to $BLOCK_MAX_LINES lines, not ${lines.size}")
        lines.forEachIndexed { i, l ->
            if (l.code == 1 && l.kind == 0) throw refuse("line $i: an account cannot block itself from sending everything")
            if (l.code == 1 && l.op == 2) throw refuse("line $i: a line about the account's own sending only blocks")
            if (lines.take(i).any { it.kind == l.kind && it.code == l.code && it.entry.contentEquals(l.entry) }) throw refuse("line $i: the body already names this line")
        }
        var body = byteArrayOf(lines.size.toByte())
        for (l in lines) body += byteArrayOf(l.op.toByte(), l.kind.toByte(), l.code.toByte()) + l.entry
        return Built(SET_BLOCK_LINES, ByteArray(0), body, linkedMapOf("lines" to JsonArray(about)), feeTimes = lines.size)
    }

    // ---- escrow requests (6) ---------------------------------------------------------------------------

    const val DECLINE_REASON_MAX = 512

    private fun typed(who: ByteArray) = if (who.size == 32) ByteArray(4) + who else who   // a bare legacy key is the ZBC account with that key
    private fun hexOf(value: JsonElement?): ByteArray = JsonText.text(value)?.takeIf { Encoding.isHex(it) }?.let { Encoding.hexToBytes(it) } ?: ByteArray(0)

    /** The other side of a decline, read from the node: an open request's row, else the sender of the transaction named. */
    private fun counterparty(client: Client, targetId: Long, target: String, me: ByteArray): ByteArray {
        val ask = if (target == "escrow") "name the counterparty as the 5th argument: the address of the escrowed transaction's sender (or '-' to leave it empty: it is then not told)"
        else "name the counterparty as the 5th argument: the requester's address, the account that sent escrow request $targetId (its requester_address on " +
            "/api/v1/escrow_requests?address=<you>), or '-' to leave it empty: it is then not told"
        if (target == "request") {
            val (status, j) = client.getJson("/api/v1/escrow_requests?address=" + hex(me), true)
            val rows = if (status == 200) (j as? JsonObject)?.get("escrow_requests") as? JsonArray else null
            for (row in rows ?: emptyList<JsonElement>()) {
                val r = row as? JsonObject ?: continue
                if (JsonText.text(r["id_str"]) == targetId.toString() && typed(hexOf(r["requester_address"])).size == 36) return typed(hexOf(r["requester_address"]))
            }
        }
        val (status, j) = client.getJson("/api/v1/transactions/$targetId", true)
        if (status == 0) throw ToolError.usage("cannot reach the node at ${client.api} to read $target $targetId (who to tell): $ask")
        if (status != 200)
            throw ToolError.usage("the node lists no open escrow request $targetId of yours and answered HTTP $status for its transaction (a node keeps a transaction for about a day): $ask")
        val o = j as? JsonObject
        if (o == null || "sender_account_address" !in o || (target == "request" && JsonText.whole(o["transaction_type"]) != BigInteger.valueOf(260)))
            throw ToolError.usage("transaction $targetId on the node is not ${if (target == "escrow") "an escrowed transaction" else "an escrow request"}: $ask")
        val who = typed(hexOf(o["sender_account_address"]))
        if (who.size != 36) throw ToolError.usage("the node's transaction $targetId names no sender: $ask")
        return who
    }

    private fun refusesEscrow(client: Client, who: ByteArray): Boolean {
        val (status, j) = client.getJson("/api/v1/accounts/" + hex(who), true)
        val policy = (if (status == 200) JsonText.whole((j as? JsonObject)?.get("transact_policy")) else null) ?: return false
        return policy.testBit(5)
    }

    private fun decline(v: Map<String, String>, sender: KeyPair, chain: String, client: Client?): Built {
        val targetId = Body.parseInteger(v["target_id"] ?: "", "int64", "target_id")
        val reason = (v["reason"] ?: "").toByteArray(); val target = v["target"].let { if (it.isNullOrEmpty()) "request" else it }; val who = v["counterparty"] ?: ""
        if (target != "request" && target != "escrow") throw ToolError.usage("target must be 'request' or 'escrow'")
        if (reason.size > DECLINE_REASON_MAX) throw ToolError.usage("reason is longer than $DECLINE_REASON_MAX bytes")
        val body = Bytes.le64(targetId) + str16(reason) + (if (target == "escrow") byteArrayOf(1) else ByteArray(0))
        var recipient = ByteArray(0); var note = ""
        if (who == "-") note = "left empty on purpose: the other side is not told"
        else if (who.isNotEmpty()) recipient = account(who, chain, "invalid counterparty address", "recipient")
        else if (client == null) note = "--offline: the other side is not told; name it as the counterparty to tell it"
        else {
            recipient = counterparty(client, targetId, target, sender.accountBytes)
            if (refusesEscrow(client, recipient)) {
                note = "left empty: ${hex(recipient)} refuses escrow transactions (its transact policy, bit 5), and a decline naming it would be refused"
                recipient = ByteArray(0)
            }
        }
        val extra = linkedMapOf<String, JsonElement>("target_id" to s(targetId.toString()), "target" to s(target), "recipient" to s(hex(recipient)))
        if (note.isNotEmpty()) extra["recipient_note"] = s(note)
        return Built(516, recipient, body, extra)
    }

    private fun fundRequest(v: Map<String, String>, sender: KeyPair, client: Client?, escrowGiven: Boolean): Built {
        val requestId = Body.parseInteger(v["request_id"] ?: "", "int64", "request_id"); val me = sender.address
        if (escrowGiven) throw ToolError.usage("--escrow-* options are not used: the request fixes the escrow terms")
        val route = "/api/v1/escrow_requests?address=$me"
        var j: JsonElement?
        val name = v["--request"]
        if (name != null) {   // the node's answer, or one row of it, saved to a file
            j = JsonText.parse(try { java.io.File(name).readBytes() } catch (e: java.io.IOException) { throw ToolError.usage("--request: cannot read $name") })
            if (j is JsonObject && "escrow_requests" !in j) j = JsonObject(mapOf("escrow_requests" to JsonArray(listOf(j))))
            else if (j is JsonArray) j = JsonObject(mapOf("escrow_requests" to j))
            if ((j as? JsonObject)?.get("escrow_requests") !is JsonArray) throw ToolError.usage("--request: $name holds no escrow request (GET $route)")
        } else if (client == null) {
            throw ToolError.usage("fund-escrow-request --offline: the request's terms come from a node; pass --request <file> holding its answer to GET $route (or run it without --offline)")
        } else {
            val (status, answer) = client.getJson(route)
            if (status != 200) throw ToolError(if (status >= 500) ExitCode.NODE_BUSY else ExitCode.REJECTED, "the node answered HTTP $status for the escrow requests")
            if ((answer as? JsonObject)?.get("escrow_requests") !is JsonArray) throw ToolError(ExitCode.INTERNAL, "unexpected escrow_requests answer from the node")
            j = answer
        }
        val given = ((j as JsonObject)["escrow_requests"] as JsonArray).firstOrNull { it is JsonObject && JsonText.text(it["id_str"]) == requestId.toString() } as? JsonObject
            ?: throw ToolError(ExitCode.NOT_FOUND, "no escrow request $requestId names $me as the payer")
        val incomplete = ToolError(ExitCode.INTERNAL, "the node's escrow request $requestId is incomplete")
        val row = ofKinds(given, "status_name" to TEXT, "requester_address" to TEXT, "approver_address" to TEXT, "proposed_amount" to WHOLE, "commission" to WHOLE, "timeout" to WHOLE,
            "instruction_hex" to TEXT, "instruction" to TEXT) ?: throw incomplete
        val status = JsonText.text(row["status_name"]) ?: ""
        if (status != "pending") throw ToolError(ExitCode.REJECTED, "escrow request $requestId is $status, not pending")
        val requester = typed(hexOf(row["requester_address"])); val approver = hexOf(row["approver_address"])
        fun number(name: String) = JsonText.whole64(row[name]) ?: 0L
        val amount = number("proposed_amount"); val commission = number("commission"); val timeout = number("timeout"); val sealed = JsonText.text(row["instruction_hex"]) ?: ""
        if (requester.isEmpty() || approver.isEmpty() || amount <= 0 || commission < 0 || timeout < 0 || !Encoding.isHex(sealed)) throw incomplete
        val instruction = if (sealed.isEmpty()) JsonText.text(row["instruction"]) ?: "" else JsonText.utf8(Encoding.hexToBytes(sealed)) ?: throw incomplete   // a payload cannot carry it
        val escrow = Escrow("", commission, timeout, instruction, approver, requestId)
        return Built(Transaction.SEND_ZBC, requester, Bytes.le64(amount),
            linkedMapOf("escrow_request_id" to s(requestId.toString()), "amount" to JsonPrimitive(amount), "requester" to row["requester_address"]!!), escrow)
    }

    // ---- an escrow approved by a fact (7) ----------------------------------------------------------------

    private fun escrowFact(v: Map<String, String>, chain: String): Built {
        fun refuse(why: String) = ToolError.usage("ApproveEscrowWhen: $why")
        val escrowHash = if (Encoding.isHex(v["escrow_hash"] ?: "")) Encoding.hexToBytes(v["escrow_hash"]!!) else throw ToolError.usage("escrow_hash must be hex")
        val until = Body.parseInteger(v["until_height"] ?: "", "uint32", "until_height")
        val fact = v["fact"] ?: ""; val a = v["a"] ?: ""; val b = v["b"] ?: ""; val c = v["c"] ?: ""; val d = v["d"] ?: ""
        val code: Int; var fields: ByteArray; var height = 0L; var least = 0L
        when (fact) {
            "height" -> { code = 1; height = whole(a, "height", most = 0xffffffffL); fields = Bytes.le32(height.toInt()) }
            "event" -> { code = 2; fields = ByteArray(0) }
            "app" -> { code = 3; fields = Bytes.le64(Body.parseInteger(a, "int64", "app_id")) + str8(if (b.isNotEmpty()) account(b, chain, "invalid winner") else ByteArray(0)) }
            "payment" -> {
                code = 4
                val token = Body.parseInteger(a, "int64", "token_id"); least = whole(b, "b")
                fields = Bytes.le64(token) + Bytes.le64(least) + str8(account(c, chain, "invalid payer")) + str8(account(d, chain, "invalid payee"))
            }
            "escrow" -> { code = 5; if (!Encoding.isHex(a, 64)) throw ToolError.usage("the other escrow's hash must be 64 hex characters"); fields = Encoding.hexToBytes(a) }
            else -> throw ToolError.usage("fact must be height, event, app, payment or escrow")
        }
        if (until == 0L) throw refuse("until_height is the last block the trigger waits in, above 0")
        if (fact == "height" && height == 0L) throw refuse("fact 1 names a height above 0")
        if (fact == "event") {
            val eventId = a.toByteArray(); val value = b.toByteArray()
            if (eventId.size !in 1..128) throw refuse("fact 2: the event id is 1 to 128 bytes")
            if (value.size > 128) throw refuse("fact 2: the value is at most 128 bytes")
            if (!(printable(a) && printable(b))) throw refuse("fact 2: the event id and the value are printable ASCII (0x20-0x7e)")
            fields = str8(eventId) + str8(value)
        }
        if (fact == "payment" && least == 0L) throw refuse("fact 4: the payment's least amount is above 0")
        if (fact == "escrow" && fields.contentEquals(escrowHash)) throw refuse("fact 5 names another escrow, not this one")
        val body = escrowHash + Bytes.le32(until.toInt()) + byteArrayOf(code.toByte()) + fields
        return Built(68, ByteArray(0), body, linkedMapOf("escrow_hash" to s(v["escrow_hash"]!!), "until_height" to JsonPrimitive(until), "fact" to s(fact), "body_hex" to s(hex(body))))
    }

    // ---- an outside source (8) -------------------------------------------------------------------------

    private val LABEL = Regex("[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?")

    /** The host a source's URL names, or "" when the URL is not one the chain takes. */
    @JvmStatic fun sourceHost(url: String): String {
        if (!url.startsWith("https://")) return ""
        val rest = url.substring(8); val slash = rest.indexOf('/')
        val host = if (slash < 0) rest else rest.substring(0, slash); val path = if (slash < 0) "" else rest.substring(slash + 1)
        val labels = host.split(".")
        if (host.length > 253 || labels.size < 2 || !labels.all { LABEL.matches(it) } || labels.last().all { it in '0'..'9' }) return ""
        return if (path.any { it.code !in 0x21..0x7e || it == '#' || it == '\\' }) "" else host
    }

    private fun outsideSource(v: Map<String, String>): Built {
        fun refuse(why: String) = ToolError.usage("DeclareSource: $why")
        val url = v["url"] ?: ""; val pointer = v["pointer"] ?: ""; val form = v["form"] ?: ""
        val first = Body.parseInteger(v["first_height"] ?: "", "uint32", "first_height"); val interval = Body.parseInteger(v["interval"] ?: "", "uint32", "interval")
        val rounds = Body.parseInteger(v["rounds"] ?: "", "uint32", "rounds")
        if (rounds > 65535) throw ToolError.usage("rounds must be between 1 and 1000")
        val decimals = Body.parseInteger(v["decimals"].let { if (it.isNullOrEmpty()) "0" else it }, "uint8", "decimals")
        if (form != "number" && form != "text") throw ToolError.usage("form must be number or text")
        if (url.toByteArray().size !in 1..256) throw refuse("the URL is 1 to 256 bytes")
        if (sourceHost(url).isEmpty())
            throw refuse("the URL is https:// and a host name (lower-case letters, digits, '-', '.'; two labels or more, the last not all digits; no IP address, " +
                "no port, no user part), then nothing or a path from '/' of printable ASCII without space or '#'")
        if (pointer.toByteArray().size > 128) throw refuse("the JSON pointer is at most 128 bytes")
        if (!printable(pointer) || (pointer.isNotEmpty() && pointer[0] != '/')) throw refuse("the JSON pointer is empty (the whole document) or begins with '/', in printable ASCII")
        if (rounds !in 1..1000) throw refuse("rounds is 1 to 1000")
        if (first == 0L) throw refuse("the first round's height is above 0")
        if (rounds == 1L && interval != 0L) throw refuse("one round has interval 0")
        if (rounds > 1 && interval < 4) throw refuse("the rounds are at least 4 blocks apart")
        if (first + interval * (rounds - 1) > 0xFFFFFFFFL) throw refuse("the last round's height does not fit 4 bytes")
        if (form == "number" && decimals > 18) throw refuse("a number is rounded to 0 to 18 decimals")
        if (form == "text" && decimals != 0L) throw refuse("a text source has decimals 0")
        val body = str16(url.toByteArray()) + str8(pointer.toByteArray()) + Bytes.le32(first.toInt()) + Bytes.le32(interval.toInt()) + Bytes.le16(rounds.toInt()) +
            byteArrayOf(if (form == "number") 0 else 1, decimals.toByte())
        return Built(69, ByteArray(0), body, linkedMapOf("url" to s(url), "pointer" to s(pointer), "first_height" to JsonPrimitive(first), "interval" to JsonPrimitive(interval),
            "rounds" to JsonPrimitive(rounds), "form" to s(form), "decimals" to JsonPrimitive(decimals), "body_hex" to s(hex(body))))
    }

    // ---- account groups (9) ----------------------------------------------------------------------------

    /** The command, then: the parameter that names the second key, the tag it signs under, the transaction type. */
    @JvmField val GROUP_CONSENT = mapOf("link-account" to Triple("member", "ZBC-GROUP-LINK", 55), "transfer-group-control" to Triple("new_controller", "ZBC-GROUP-CONTROL", 58))

    /** What the address that joins a group, or takes its control, signs. */
    @JvmStatic fun groupConsentDigest(tag: String, genesisHash: ByteArray, controller: ByteArray, second: ByteArray, validUntilHeight: Long, linkSeq: Long): ByteArray =
        Encoding.sha3(tag.toByteArray(), genesisHash, str8(controller), str8(second), Bytes.u32(validUntilHeight, "valid_until_height"), Bytes.u32(linkSeq, "link_seq"))

    private fun groupConsent(command: String, v: Map<String, String>, sender: KeyPair, ctx: SigningContext): Built {
        val (who, tag, type) = GROUP_CONSENT[command]!!
        val keyText = v["${who}_privkey"] ?: ""
        if (!Encoding.isHex(keyText, 64)) throw ToolError.usage("${who}_privkey must be 64 hex characters (a 32-byte private key)")
        val other = KeyPair.fromHex(keyText)
        val until = Body.parseInteger(v["valid_until_height"] ?: "", "uint32", "valid_until_height")
        val seq = Body.parseInteger(v["link_seq"].let { if (it.isNullOrEmpty()) "0" else it }, "uint32", "link_seq")
        val genesis = needGenesis(ctx, "a group consent is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")
        val signature = other.sign(groupConsentDigest(tag, genesis, sender.accountBytes, other.accountBytes, until, seq))
        val body = byteArrayOf(1) + str8(other.accountBytes) + Bytes.le32(until.toInt()) + Bytes.le32(seq.toInt()) + byteArrayOf(0) + str16(signature)
        return Built(type, ByteArray(0), body, linkedMapOf(who to s(other.address), "valid_until_height" to JsonPrimitive(until), "link_seq" to JsonPrimitive(seq)))
    }

    // ---- the rest --------------------------------------------------------------------------------------

    @JvmField val POLICY_CATEGORIES = listOf("payments", "apps", "tokens", "exchange", "data", "escrow", "node", "bridge", "governance")

    private fun transactPolicy(v: Map<String, String>): Built {
        var mask = 0; val refused = ArrayList<JsonElement>()
        for (c in (v["categories"] ?: "").split(",").map { it.trim(' ', '\t') }) {
            if (c == "" || c == "none" || c == "0") continue
            if (c !in POLICY_CATEGORIES) throw ToolError.usage("unknown category '$c' (${POLICY_CATEGORIES.joinToString(",")})")
            mask = mask or (1 shl POLICY_CATEGORIES.indexOf(c))
            refused.add(s(c))
        }
        return Built(50, ByteArray(0), Bytes.le16(mask), linkedMapOf("mask" to JsonPrimitive(mask), "refused" to JsonArray(refused)))
    }

    private fun allowanceReply(v: Map<String, String>, client: Client?, messageBytes: Int, feeGiven: Boolean): Built {
        val offer = Body.parseInteger(v["offer_tx_id"] ?: "", "int64", "offer_tx_id")
        if (client == null) throw ToolError.usage("allowance-reply asks the node for the allowance; it does not run --offline")
        val (status, j) = client.getJson("/api/v1/allowances/$offer?message_bytes=$messageBytes")
        if (status == 404) throw ToolError(ExitCode.NOT_FOUND, "no reply allowance of this offer (never offered, or finished and forgotten)")
        if (status != 200) throw ToolError(if (status >= 500) ExitCode.NODE_BUSY else ExitCode.REJECTED, "the node answered HTTP $status for the allowance")
        val a = ofKinds(j, "giver" to TEXT, "can_reply" to YES_NO, "why_not" to TEXT, "left" to WHOLE, "replies_left" to WHOLE)
        if (a == null || hexOf(a["giver"]).isEmpty()) throw noAnswer("allowance")
        if (!JsonText.isTrue(a["can_reply"])) throw ToolError(ExitCode.REJECTED, "the allowance cannot pay a reply now: ${if (JsonText.given(a["why_not"])) JsonText.words(a["why_not"]) else "unknown"}")
        return Built(71, hexOf(a["giver"]), Bytes.le64(offer),
            linkedMapOf("offer_tx_id" to s(offer.toString()), "left" to (a["left"] ?: JsonPrimitive(0)), "replies_left" to (a["replies_left"] ?: JsonPrimitive(0))),
            fee = if (feeGiven) null else namedFee(a, listOf("reply_minimum_fee"), "allowance"))   // a fee that was typed stands, and the node's is not read
    }

    /** The labels of `custom` this object builds. batch, voucher_create and voucher_claim have their own run (the command line). */
    @JvmField val CUSTOM = listOf("send_message", "sender_list", "block_lines", "transact_policy", "decline", "fund_escrow_request", "escrow_fact", "outside_source", "group_consent", "allowance_reply")

    /**
     * The parts of one transaction whose description has a `custom` label of [CUSTOM]. [client] null: nothing is asked of a node.
     * [feeGiven]: the caller names the fee, so the node's own figure (allowance-reply) is not read and [Built.fee] is null.
     */
    @JvmStatic @JvmOverloads
    fun build(def: TxDef, v: Map<String, String>, sender: KeyPair, ctx: SigningContext, chain: String = "", client: Client? = null, messageBytes: Int = 0, escrowGiven: Boolean = false,
              feeGiven: Boolean = false): Built {
        val command = def.command
        return when (def.custom) {
            "send_message" -> {
                if (messageBytes == 0) throw ToolError.usage("send-message carries only its message: give --message <text> (--encrypt seals it to the recipient)")
                Built(0, account(v["recipient"] ?: "", chain, "invalid recipient address: " + Body.shown(v["recipient"] ?: ""), "recipient"), ByteArray(0))
            }
            "sender_list" -> senderList(command, v, sender, ctx, chain, client)
            "block_lines" -> blockLines(command, v, sender, ctx, chain, client)
            "transact_policy" -> transactPolicy(v)
            "decline" -> decline(v, sender, chain, client)
            "fund_escrow_request" -> fundRequest(v, sender, client, escrowGiven)
            "escrow_fact" -> escrowFact(v, chain)
            "outside_source" -> outsideSource(v)
            "group_consent" -> groupConsent(command, v, sender, ctx)
            "allowance_reply" -> allowanceReply(v, client, messageBytes, feeGiven)
            else -> throw ToolError.internal("no builder for $command")
        }
    }
}
