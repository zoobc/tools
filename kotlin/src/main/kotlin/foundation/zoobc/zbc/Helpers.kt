// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc

import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.io.File
import java.io.IOException
import java.math.BigInteger

/** The commands that send no transaction (spec/helpers.json; what each does: spec/commands.md 12). */
object Helpers {
    /** Exit code, the JSON answer, the text of --verbose. */
    class Answer(val code: Int, val json: JsonObject, val text: String)

    private fun hex(b: ByteArray) = Encoding.bytesToHex(b)
    private fun s(text: String) = JsonPrimitive(text)
    private fun words(e: JsonElement?) = if (e == null) "" else JsonText.words(e)

    private fun two(v: Map<String, String>, a: String, b: String, chain: String): Pair<ByteArray, ByteArray> =
        Commands.account(v[a] ?: "", chain, "not an address: " + (v[a] ?: "")) to Commands.account(v[b] ?: "", chain, "not an address: " + (v[b] ?: ""))

    private fun entry(command: String, ctx: SigningContext, holder: ByteArray, sender: ByteArray): Answer {
        val genesis = Commands.needGenesis(ctx, Commands.ENTRY_NEEDS_CHAIN)
        val entry = hex(Commands.senderEntry(genesis, holder, sender))
        val out = linkedMapOf<String, JsonElement>("holder" to s(hex(holder)), "sender" to s(hex(sender)), "genesis_hash" to s(hex(genesis)), "entry" to s(entry))
        if (command == "block-entry") {
            out["property"] = s("block:funds:$entry")
            return Answer(ExitCode.OK, JsonObject(out), "Entry:    $entry\nProperty: block:<kind>:$entry\n")
        }
        out["accept_property"] = s("senders:accept:$entry"); out["refuse_property"] = s("senders:refuse:$entry")
        return Answer(ExitCode.OK, JsonObject(out), "Entry:   $entry\nAccept:  senders:accept:$entry\nRefuse:  senders:refuse:$entry\n")
    }

    private fun check(command: String, v: Map<String, String>, client: Client, chain: String): Answer {
        val (recipient, sender) = two(v, "recipient", "sender", chain)
        if (command == "sender-list-check") {
            val j = client.getOrThrow("/api/v1/accounts/${hex(recipient)}/sender-list/check?sender=${hex(sender)}")
            val ok = JsonText.isTrue(j["accepted"])
            return Answer(if (ok) ExitCode.OK else ExitCode.REJECTED, j, "${if (ok) "ACCEPTED" else "REFUSED"} (${words(j["mode"])}): ${words(j["reason"])}\n")
        }
        val kind = v["type"].let { if (it.isNullOrEmpty()) "1" else it }
        if (!Body.digitsOnly(kind)) throw ToolError.usage("the type is a transaction type number")
        val j = client.getOrThrow("/api/v1/accounts/${hex(recipient)}/block-lines/check?sender=${hex(sender)}&type=$kind")
        val blocked = JsonText.isTrue(j["blocked"])
        return Answer(if (blocked) ExitCode.REJECTED else ExitCode.OK, j, "${if (blocked) "BLOCKED: " else "ARRIVES: "}${words(j["reason"])}\n")
    }

    private fun show(command: String, v: Map<String, String>, client: Client, context: () -> SigningContext, chain: String): Answer {
        val lists = command == "sender-list-show"
        val account = Commands.account(v["account"] ?: "", chain, "not an address: " + (v["account"] ?: ""))
        val route = if (lists) "sender-list?limit=2001" else "block-lines?limit=2000"; val member = if (lists) "entries" else "lines"
        val texts = if (lists) listOf("list", "entry") else listOf("action", "kind", "who")
        val rows = ArrayList<JsonObject>()
        var out = LinkedHashMap<String, JsonElement>()
        var after = ""
        for (n in 0 until 10) {
            val page = client.getOrThrow("/api/v1/accounts/${hex(account)}/$route${if (after.isNotEmpty()) "&after=$after" else ""}")
            rows.addAll(Commands.answeredRows(page, member, texts))
            if (out.isEmpty()) out = LinkedHashMap(page)
            after = JsonText.text(page["next"]) ?: break
        }
        out[member] = JsonArray(rows)
        out.remove("next")
        v["--test"]?.let { name ->
            val genesis = Commands.needGenesis(context(), Commands.ENTRY_NEEDS_CHAIN)
            val addresses = try { String(File(name).readBytes(), Charsets.UTF_8).split("\n").map { it.trim(' ', '\t', '\r') } } catch (e: IOException) { throw ToolError.usage("--test: cannot read $name") }
            val holder = Commands.answeredHolder(JsonObject(out), "holder")
            val tested = ArrayList<JsonElement>()
            for (text in addresses.filter { it.isNotEmpty() && it[0] != '#' }) {
                val entry = try { hex(Commands.senderEntry(genesis, holder, Address.parseAccount(text, chain).bytes)) }
                catch (e: IllegalArgumentException) { tested.add(JsonObject(linkedMapOf("address" to s(text), "error" to s("not an address")))); continue }
                val row = linkedMapOf<String, JsonElement>("address" to s(text), "entry" to s(entry))
                if (lists) {
                    val on = rows.filter { JsonText.text(it["entry"]) == entry }.map { JsonText.text(it["list"]) }
                    row["on_accept_list"] = JsonPrimitive("accept" in on); row["on_refuse_list"] = JsonPrimitive(on.any { it != "accept" })
                } else row["lines"] = JsonArray(rows.filter { JsonText.text(it["who"]) == entry }.map { s("${words(it["action"])} ${words(it["kind"])}") })
                tested.add(JsonObject(row))
            }
            out["tested"] = JsonArray(tested)
        }
        return JsonObject(out).let { Answer(ExitCode.OK, it, JsonText.pretty(it) + "\n") }
    }

    private fun storageDuty(v: Map<String, String>, client: Client): Answer {
        var node = v["node"] ?: ""
        v["--node"]?.let { if (node.isNotEmpty() && node != it) throw ToolError.usage("the node is named twice (an argument and --node)"); node = it }
        if (node.startsWith("ZNK_")) node = try { hex(Address.parseKey32(node)) } catch (e: IllegalArgumentException) { throw ToolError.usage("--node: ${e.message}") }
        if (node.isNotEmpty() && !Body.digitsOnly(node) && !Encoding.isHex(node, 64)) throw ToolError.usage("--node must be a node id, its ZNK_ name or its key hash (64 hex): $node")
        val j = client.getOrThrow("/api/v1/storage/duty" + (if (node.isNotEmpty()) "?node=$node" else ""))
        return Answer(ExitCode.OK, j, JsonText.pretty(j) + "\n")
    }

    const val CANCEL_AT_A_GATEWAY = "this address takes no cancel (a gateway passes only GET and POST): give the API of the node that holds the transaction, --api http://<node>:8080"

    /** What the sender of a pending transaction signs to have one node drop it. */
    @JvmStatic fun cancelPendingDigest(genesisHash: ByteArray, transactionHash: ByteArray, timestamp: Long): ByteArray =
        Encoding.sha3("ZBC-CANCEL-v2".toByteArray(), genesisHash, transactionHash, Bytes.le64(timestamp))

    private fun cancelPending(v: Map<String, String>, client: Client, context: () -> SigningContext, offline: Boolean, timestamp: Long): Answer {
        if (!Encoding.isHex(v["sender_privkey"] ?: "", 64)) throw ToolError.usage("sender_privkey must be 64 hex characters (a 32-byte private key)")
        val kp = KeyPair.fromHex(v["sender_privkey"]!!)
        if (!Encoding.isHex(v["transaction_hash"] ?: "", 64)) throw ToolError.usage("transaction hash must be 64 hex characters")
        if (offline) throw ToolError.usage("cancel-pending asks a node to drop a transaction it holds, so it does not run --offline: run it without --offline, against the node that holds the transaction")
        val genesis = Commands.needGenesis(context(), "the cancel request is bound to one chain: it needs the chain's genesis (a node, or --genesis <hex>)")
        val txHash = v["transaction_hash"]!!.lowercase()
        val digest = cancelPendingDigest(genesis, Encoding.hexToBytes(txHash), timestamp)
        val signature = kp.sign(digest)
        val (status, answer) = client.cancelPending(txHash, signature, timestamp)
        val code = when { status == 200 -> ExitCode.OK; status == 404 -> ExitCode.NOT_FOUND; status == 403 -> ExitCode.VERIFY_FAILED; status >= 500 -> ExitCode.NODE_BUSY; else -> ExitCode.REJECTED }
        val out = LinkedHashMap<String, JsonElement>(answer as? JsonObject ?: mapOf("raw" to answer))
        out["http_code"] = JsonPrimitive(status); out["timestamp"] = JsonPrimitive(timestamp); out["digest"] = s(hex(digest)); out["signature"] = s(hex(signature))
        if (status == 405) out["hint"] = s(CANCEL_AT_A_GATEWAY)   // a gateway: the way out is named, in the answer and for a person on standard error
        return Answer(code, JsonObject(out), "Signed at: $timestamp\nDigest:    ${hex(digest)}\n${JsonText.dumps(answer)}\n")
    }

    private fun registrationProof(v: Map<String, String>, context: () -> SigningContext): Answer {
        val kind = v["kind"] ?: ""
        if (kind != "gateway" && kind != "relay") throw ToolError.usage("kind must be gateway or relay, got \"$kind\"")
        val owner = try { Address.parseAccount(v["owner"] ?: "") } catch (e: IllegalArgumentException) { throw ToolError.usage("owner: ${e.message}") }
        val domain = v["domain"] ?: ""; val url = v["url"] ?: ""; var gateway = v["gateway_key"] ?: ""
        if (domain.toByteArray().size !in 1..256) throw ToolError.usage("domain length must be 1-256")
        if (url.toByteArray().size !in 1..1024) throw ToolError.usage("url length must be 1-1024")
        if (kind == "gateway" && gateway.isNotEmpty()) throw ToolError.usage("a gateway's registration names no gateway key: leave gateway_key empty")
        if (kind == "relay" && gateway.isEmpty()) throw ToolError.usage("a relay's registration names the gateway it serves: give gateway_key")
        if (kind == "relay") gateway = try { hex(Address.parseKey32(gateway)) } catch (e: IllegalArgumentException) { throw ToolError.usage("gateway_key: ${e.message}") }
        val key = v["registered_privkey"] ?: ""
        if (key.isEmpty()) throw ToolError.usage("the $kind key's private key signs the proof: set ZBC_REGISTERED_KEY or pass - to read it from stdin")
        if (!Encoding.isHex(key, 64)) throw ToolError.usage("registered_privkey: Private key must be 64 hex characters (32 bytes)")
        val kp = KeyPair.fromHex(key)
        val genesis = Commands.needGenesis(context(), "the key proof binds the chain's genesis hash: name the chain (--genesis <hex>, or a node), not v1")
        val registration = linkedMapOf("${kind}_key" to hex(kp.publicKey))
        if (kind == "relay") registration["gateway_key"] = gateway
        registration["domain"] = domain; registration["url"] = url
        val def = Spec.command("register-$kind")!!
        val tag = Custom.REGISTRY_KEY_PROOF[def.command]!!.second
        val bodyContext = Body.Context(kp)
        val body = def.body.filter { it.name != "key_proof" }.fold(ByteArray(0)) { acc, f -> acc + Body.encodeField(f, registration, bodyContext) }
        val message = Custom.registryKeyProofMessage(tag, genesis, owner.bytes, body)
        val proof = hex(kp.sign(message))
        registration["key_proof"] = proof
        val reg = JsonObject(registration.mapValues { s(it.value) })
        val out = JsonObject(linkedMapOf("success" to JsonPrimitive(true), "kind" to s(kind), "tag" to s(tag), "genesis_hash" to s(hex(genesis)), "owner" to s(owner.display),
            "owner_account_hex" to s(hex(owner.bytes)), "registered_key" to s(hex(kp.publicKey)), "signed_message_bytes" to JsonPrimitive(message.size), "proof" to s(proof), "registration" to reg))
        return Answer(ExitCode.OK, out, "Key proof:    $proof\nRegistration: ${JsonText.dumps(reg)}\n(the owner adds sender_privkey and sends it: zbc-cli register-$kind --json-input)\n")
    }

    // ---- the wallet's update notice --------------------------------------------------------------------

    const val NOTICE_FUTURE_SLACK = 600L
    const val MILLISECONDS_FROM = 100000000000L

    /** An account as its 64-hex key, from ZBC_..., 64 hex or 72 hex; "" when it is none of those. */
    private fun publisherKey(value: JsonElement?): String {
        val text = JsonText.text(value) ?: return ""
        if (text.startsWith("ZBC_")) return Message.publicKeyOf(text)?.let { hex(it) } ?: ""
        var h = text.lowercase()
        if (h.length == 72 && h.startsWith("00000000")) h = h.substring(8)
        return if (Encoding.isHex(h, 64)) h else ""
    }

    private fun httpsAddress(u: String): Boolean {
        if (u.length > 512 || !u.startsWith("https://") || !u.all { it.code in 0x21..0x7e && it !in "\"'\\<>`" }) return false
        val rest = u.substring(8)
        val host = rest.split('/', '?', '#', limit = 2)[0]
        return rest.isNotEmpty() && rest[0] !in "/:@" && host.isNotEmpty() && '@' !in host
    }

    private val VERSION = Regex("[A-Za-z0-9][A-Za-z0-9._-]{0,31}")

    /** Pair("ok", the notice's fields), Pair("none", why) or Pair("refused", why): the newest wallet.release the publisher set on itself. */
    @JvmStatic fun checkWalletNotice(given: JsonElement?, publisher: String, now: Long): Pair<String, JsonObject> {
        fun refused(why: String) = "refused" to JsonObject(mapOf("reason" to s(why)))
        val key = publisherKey(s(publisher))
        if (key.isEmpty()) return refused("the publisher is not an account address")
        var answer = given as? JsonObject
        if (answer != null && "found" in answer && "datasets" !in answer) {
            if (!JsonText.isBool(answer["found"])) return refused("the node's answer is not one row")
            val found = JsonText.isTrue(answer["found"])
            if (found && !(publisherKey(answer["setter"]) == key && key == publisherKey(answer["recipient"])))
                return refused("the node answered a row the publisher did not set on itself (setter ${(if (JsonText.given(answer["setter"])) words(answer["setter"]) else "").take(16)}…): not the publisher's notice")
            answer = JsonObject(mapOf("datasets" to JsonArray(if (found) listOf(answer) else emptyList())))
        }
        val datasets = answer?.get("datasets") as? JsonArray ?: return refused("the node's answer holds no datasets list")
        var newest: JsonObject? = null; var newestHeight = BigInteger.ZERO; var tie = false; var others = 0
        for (item in datasets) {
            val row = item as? JsonObject ?: continue
            if (JsonText.text(row["property"]) != "wallet.release") continue
            if (publisherKey(row["setter"]) != key) { others++; continue }
            val height = JsonText.whole(row["height"])
            if (height == null || height.signum() < 0 || height.bitLength() > 63) continue   // as if the row were not there
            if (newest == null || height > newestHeight) { newest = row; newestHeight = height; tie = false }
            else if (height == newestHeight && (row["value"] ?: s("")) != (newest["value"] ?: s(""))) tie = true
        }
        if (newest == null) return "none" to JsonObject(mapOf("reason" to s("no wallet.release set by the publisher" + if (others > 0) " ($others row(s) set by other accounts ignored)" else "")))
        if (tie) return refused("two different notices set at one height")
        val n = JsonText.text(newest["value"] ?: s(""))?.let { JsonText.parse(it) } as? JsonObject ?: return refused("the notice is not a JSON object")
        fun field(k: String) = JsonText.text(n[k]) ?: "\u0001"
        val version = field("version"); val sha256 = field("sha256"); val url = field("url"); val sig = field("sig")
        val published = JsonText.whole(n["published"])
        if (!VERSION.matches(version)) return refused("the notice's version is not a version")
        if (!Encoding.isHex(sha256, 64)) return refused("the notice's sha256 is not 64 hex")
        if (!httpsAddress(url)) return refused("the notice's url is not an https address")
        if (published == null || published.signum() <= 0) return refused("the notice's published is not a time")
        if (published >= BigInteger.valueOf(MILLISECONDS_FROM)) return refused("the notice's published time reads as milliseconds, not seconds")
        if (published.toLong() > now + NOTICE_FUTURE_SLACK) return refused("the notice is published ${published.toLong() - now} s after this box's clock (more than 10 minutes ahead)")
        if (!Encoding.isHex(sig, 128)) return refused("the notice carries no signature")
        val text = "ZBC-UPDATE-NOTICE-v1|$version|${sha256.lowercase()}|$url|$published"
        if (!Ed25519.verify(text.toByteArray(), Encoding.hexToBytes(sig), Encoding.hexToBytes(key))) return refused("the notice's signature is not the publisher's")
        return "ok" to JsonObject(linkedMapOf("version" to s(version), "sha256" to s(sha256.lowercase()), "url" to s(url), "published" to JsonText.of(published), "height" to JsonText.of(newestHeight)))
    }

    private fun verifyWalletNotice(v: Map<String, String>): Answer {
        val name = v["answer_file"] ?: ""
        val f = File(name)
        if (f.isFile && f.length() > 16L * 1024 * 1024) throw ToolError.usage("the answer file is larger than 16 MiB")
        val text = try { f.readBytes() } catch (e: IOException) { throw ToolError.usage("cannot read the answer file $name") }
        val (verdict, fields) = checkWalletNotice(JsonText.parse(text), v["publisher"] ?: "", System.currentTimeMillis() / 1000)
        val code = when (verdict) { "ok" -> ExitCode.OK; "none" -> ExitCode.NOT_FOUND; else -> ExitCode.VERIFY_FAILED }
        val out = linkedMapOf<String, JsonElement>("success" to JsonPrimitive(verdict == "ok"), "verdict" to s(verdict), "exit_code" to JsonPrimitive(code), "error_class" to s(ExitCode.errorClass(code)))
        out.putAll(fields)
        val line = if (verdict == "ok") "ok ${words(fields["version"])} ${words(fields["sha256"])} ${words(fields["published"])} ${words(fields["height"])} ${words(fields["url"])}"
                   else "$verdict ${words(fields["reason"])}"
        return Answer(code, JsonObject(out), line + "\n")
    }

    /** Run one helper. [context]: the chain to sign for, asked only when the helper needs it. */
    @JvmStatic fun run(command: String, v: Map<String, String>, client: Client, context: () -> SigningContext, offline: Boolean, chain: String, timestamp: Long): Answer {
        when (command) {
            "sender-list-entry", "block-entry" -> { val (holder, sender) = two(v, "holder", "sender", chain); return entry(command, context(), holder, sender) }
            "registration-proof" -> return registrationProof(v, context)
            "verify-wallet-notice" -> return verifyWalletNotice(v)
            "cancel-pending" -> return cancelPending(v, client, context, offline, timestamp)
        }
        if (offline) throw ToolError.usage("$command reads the node; it does not run --offline")
        return when (command) {
            "sender-list-check", "block-check" -> check(command, v, client, chain)
            "sender-list-show", "block-show" -> show(command, v, client, context, chain)
            "storage-duty" -> storageDuty(v, client)
            else -> throw ToolError.internal("no such helper: $command")
        }
    }
}
