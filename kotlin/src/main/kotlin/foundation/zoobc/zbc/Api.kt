// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import kotlinx.serialization.json.buildJsonObject
import kotlinx.serialization.json.put
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.IOException
import java.io.InputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.net.SocketTimeoutException
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

/** The API answered node/info and named no chain to sign for. */
class NoChainNamed(code: Int, message: String) : ToolError(code, message)

/** The API's answer is longer than [Client.ANSWER_LIMIT]: it was not read to its end. */
class AnswerTooLong(code: Int, message: String) : ToolError(code, message)

/**
 * The node/gateway HTTP client (spec/api.md), on plain sockets: no redirect is followed, whatever the method; an answer is
 * read up to 4 MiB and must be whole; [timeoutSeconds] bounds each wait on the node (to connect, to send, for the next part
 * of its answer), not the whole call.
 */
class Client @JvmOverloads constructor(api: String = "http://localhost:8080", val timeoutSeconds: Long = 20) {
    /** As it was given: the words of an error name it so. */
    val givenApi: String = api
    private val url = readUrl(api)
    /** The URL that is asked; empty when it is refused. */
    val api: String = url.asked
    /** Why the URL is refused; then no request is ever made. */
    val refused: String = url.refused
    /** The header Location of the last answer: where a redirect points, which is reported and never followed. */
    var location: String = ""
        private set

    /** One HTTP answer: [json] is null when the body is no JSON (or the JSON null). */
    class Reply(val status: Int, val text: String, val json: JsonElement?) {
        /** The JSON, or the text. */
        fun body(): JsonElement = json ?: JsonPrimitive(text)
    }

    private class NeverConnected(val reason: IOException) : IOException(reason.message)

    private fun readLine(input: InputStream, first: Boolean = false): String {
        val line = ByteArrayOutputStream()
        while (true) {
            val c = input.read()
            if (c < 0) { if (first && line.size() == 0) throw IOException("the connection closed without an answer"); throw IOException("the answer ended in the middle of a line") }
            if (c == '\n'.code) break
            line.write(c)
            if (line.size() > 65536) throw IOException("a line of the answer is longer than 64 KiB")
        }
        return String(line.toByteArray(), Charsets.ISO_8859_1).trimEnd('\r')
    }

    /** Exactly [n] bytes, or as many as the limit leaves room for; an answer that ends before them was not received. */
    private fun readSome(input: InputStream, n: Long, into: ByteArrayOutputStream) {
        var left = n
        val buf = ByteArray(65536)
        while (left > 0 && into.size() <= ANSWER_LIMIT) {
            val got = input.read(buf, 0, minOf(left, buf.size.toLong(), (ANSWER_LIMIT + 1 - into.size()).toLong()).toInt())
            if (got < 0) throw IOException("the answer ended $left bytes before the length it names")
            into.write(buf, 0, got); left -= got
        }
    }

    private fun exchange(method: String, path: String, body: ByteArray?): Pair<Int, ByteArray> {
        val ms = (timeoutSeconds * 1000).coerceIn(1, Int.MAX_VALUE.toLong()).toInt()
        var socket: Socket? = null
        // nothing is asked under another name or path than the one that was given (a variable that is no UTF-8 holds U+FFFD), nor
        // with a page's cursor out of an answer that would end the request's first line
        if (!(url.host + url.prefix + path).all { it.code in 0x21..0x7e }) throw NeverConnected(IOException("the URL holds a character that no request can carry"))
        try {
            var failed: IOException? = null
            for (address in try { InetAddress.getAllByName(url.host) } catch (e: IOException) { throw NeverConnected(e) }) {
                val s = Socket()
                try { s.connect(InetSocketAddress(address, url.port), ms); socket = s; break }
                catch (e: SocketTimeoutException) { s.close(); throw e }
                catch (e: IOException) { s.close(); failed = e }
            }
            var s = socket ?: throw NeverConnected(failed ?: IOException("no address"))
            s.soTimeout = ms
            if (url.scheme == "https") {
                try {
                    val tls = (SSLSocketFactory.getDefault() as SSLSocketFactory).createSocket(s, url.host, url.port, true) as SSLSocket
                    tls.sslParameters = tls.sslParameters.also { it.endpointIdentificationAlgorithm = "HTTPS" }
                    tls.startHandshake()
                    s = tls; socket = tls
                } catch (e: SocketTimeoutException) { throw e } catch (e: IOException) { throw NeverConnected(e) }
            }
            val head = StringBuilder("$method ${url.prefix}$path HTTP/1.1\r\nHost: ${url.named}\r\nAccept-Encoding: identity\r\n")
            head.append("Accept: application/json\r\nUser-Agent: zbc-cli/1.0\r\nConnection: close\r\n")
            if (body != null) head.append("Content-Type: application/json\r\nContent-Length: ${body.size}\r\n")
            val out = s.getOutputStream()
            out.write(head.append("\r\n").toString().toByteArray(Charsets.ISO_8859_1))
            if (body != null) out.write(body)
            out.flush()
            val input = BufferedInputStream(s.getInputStream())
            var status: Int
            val headers = HashMap<String, String>()
            while (true) {
                val parts = readLine(input, true).split(" ")
                status = (if (parts.size >= 2 && parts[0].startsWith("HTTP/") && parts[1].length == 3 && parts[1].all { it in '0'..'9' }) parts[1].toInt() else null)
                    ?: throw IOException("no HTTP answer")
                headers.clear()
                for (n in 0..1000) {
                    val line = readLine(input)
                    if (line.isEmpty()) break
                    if (n == 1000) throw IOException("the answer has more than 1000 header lines")
                    val colon = line.indexOf(':')
                    if (colon <= 0) continue
                    val name = line.substring(0, colon).trim().lowercase(); val value = line.substring(colon + 1).trim()
                    // whole by the length it names (api.md): two lengths that differ name none
                    if (name == "content-length" && headers[name].let { it != null && it != value }) throw IOException("the answer names two lengths")
                    headers[name] = if (name == "transfer-encoding" && name in headers) headers[name] + ", " + value else value
                }
                if (status !in 100..199) break   // 100 Continue and its like: the answer follows
            }
            location = headers["location"] ?: ""
            val raw = ByteArrayOutputStream()
            val length = headers["content-length"]
            if (method == "HEAD" || status == 204 || status == 304) {
                // an answer that has no body by its status: a length in its header names nothing that is owed
            } else if (headers["transfer-encoding"] != null) {
                if (headers["transfer-encoding"]!!.lowercase() != "chunked") throw IOException("the answer has a Transfer-Encoding this tool does not read")
                while (raw.size() <= ANSWER_LIMIT) {
                    val size = readLine(input).substringBefore(';').trim()
                    if (size.isEmpty() || size.length > 15 || !size.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' }) throw IOException("the answer's chunk has no length")
                    val n = size.toLong(16)
                    if (n == 0L) { while (readLine(input).isNotEmpty()) { /* trailers */ }; break }
                    readSome(input, n, raw)
                    if (raw.size() <= ANSWER_LIMIT && readLine(input).isNotEmpty()) throw IOException("the answer's chunk does not end where it says")
                }
            } else if (length != null) {
                if (length.isEmpty() || length.length > 18 || !length.all { it in '0'..'9' }) throw IOException("the answer's Content-Length is no number")
                readSome(input, length.toLong(), raw)
            } else {
                val buf = ByteArray(65536)
                while (raw.size() <= ANSWER_LIMIT) { val got = input.read(buf, 0, minOf(buf.size, ANSWER_LIMIT + 1 - raw.size())); if (got < 0) break; raw.write(buf, 0, got) }
            }
            return status to raw.toByteArray()
        } finally {
            try { socket?.close() } catch (e: IOException) { /* nothing to do */ }
        }
    }

    private fun call(method: String, path: String, body: ByteArray? = null): Reply {
        if (refused.isNotEmpty()) throw ToolError(ExitCode.USAGE, "--api: $refused", mapOf("outcome" to JsonPrimitive("not_sent")))
        val (status, raw) = try { exchange(method, path, body) }
        catch (e: SocketTimeoutException) { throw ToolError(ExitCode.TIMEOUT, "Timed out: $path on $api") }
        catch (e: NeverConnected) {
            throw ToolError(ExitCode.NODE_UNREACHABLE, "Connection failed: $path on $api: ${e.reason.message ?: e.reason.javaClass.simpleName}", mapOf("outcome" to JsonPrimitive("not_sent")))
        }
        catch (e: IOException) { throw ToolError(ExitCode.NODE_UNREACHABLE, "Connection failed: $path on $api: ${e.message ?: e.javaClass.simpleName}") }   // it broke after connecting
        if (raw.size > ANSWER_LIMIT)   // whether a node took what was sent is not known
            throw AnswerTooLong(ExitCode.NODE_UNREACHABLE, "the answer of $givenApi to ${path.substringBefore('?')} is longer than 4 MiB ($ANSWER_LIMIT bytes) and was not read to its end: " +
                "that is no answer of a ZooBC node")
        // a body that is not wholly JSON (api.md 1) is read as one that is no JSON at all
        val parsed = JsonText.parse(raw)
        return Reply(status, String(raw, Charsets.UTF_8), if (parsed is JsonNull) null else parsed)
    }

    /** GET a route: (HTTP status, the JSON or null). [quiet]: no answer at all is status 0 instead of an error. */
    @JvmOverloads fun getJson(path: String, quiet: Boolean = false): Pair<Int, JsonElement?> {
        val r = try { call("GET", path) } catch (e: ToolError) { if (quiet) return 0 to null; throw e }
        return r.status to r.json
    }

    /** GET a route whose answer is a JSON object; any other answer is an error with the contract's exit code. */
    fun getOrThrow(path: String): JsonObject {
        val r = call("GET", path)
        val j = r.json as? JsonObject
        if (r.status != 200 || j == null) {
            val why = (r.json as? JsonObject)?.get("error")?.let { JsonText.dumps(it) } ?: r.text.take(200)
            throw ToolError(if (r.status >= 500) ExitCode.NODE_BUSY else if (r.status == 404) ExitCode.NOT_FOUND else ExitCode.REJECTED, "the node answered HTTP ${r.status}: $why",
                mapOf("http_code" to JsonPrimitive(r.status)))
        }
        return j
    }

    /** DELETE /api/v1/transactions/pending/<hash> (commands.md 12.6): (HTTP status, the JSON or the text). */
    fun cancelPending(txHash: String, signature: ByteArray, timestamp: Long): Pair<Int, JsonElement> {
        val r = call("DELETE", "/api/v1/transactions/pending/$txHash", JsonText.dumps(buildJsonObject { put("signature", Encoding.bytesToHex(signature)); put("timestamp", timestamp) }).toByteArray())
        return r.status to r.body()
    }

    /** GET /api/v1/node/info: the JSON as the node gave it (an empty object when it is none). */
    fun nodeInfo(): JsonElement {
        val r = call("GET", "/api/v1/node/info")
        if (r.status != 200) throw ToolError(if (r.status >= 500) ExitCode.NODE_BUSY else ExitCode.NODE_UNREACHABLE,
            "cannot read /api/v1/node/info from $givenApi (HTTP ${r.status}) to learn which chain to sign for; pass --genesis <hex> to sign for a known chain", mapOf("http_code" to JsonPrimitive(r.status)))
        return r.json ?: JsonObject(emptyMap())
    }

    /** GET /api/v1/blockchain/fee-params, for [NodeKeys.typedNodeKeys]; null when it cannot be read. */
    fun feeParams(): JsonObject? = try { call("GET", "/api/v1/blockchain/fee-params").takeIf { it.status == 200 }?.json as? JsonObject } catch (e: ToolError) { null }

    /**
     * GET /api/v1/blockchain/estimate-fee: the least fee of a transaction of these sizes (api.md 3c); null when it cannot be
     * read. A price is a whole number from 0 up that fits 64 bits: -1, "5", 1e30, 5.5, true are no answer, never a low price.
     */
    fun estimateFee(query: List<Pair<String, String>>): BigInteger? {
        val r = try { call("GET", "/api/v1/blockchain/estimate-fee?" + query.joinToString("&") { "${quote(it.first)}=${quote(it.second)}" }) } catch (e: ToolError) { return null }
        val fee = if (r.status == 200) JsonText.whole((r.json as? JsonObject)?.get("minimum_fee")) else null
        return fee?.takeIf { it.signum() >= 0 && it < TWO64 }
    }

    /**
     * The chain to sign for, as the node names it (api.md 1): `signing_version`, a JSON integer of 2 or more that fits 64 bits
     * (read at its full width, never cut to 32 bits), and a genesis hash of 64 hex characters. Any other answer names no chain:
     * [NoChainNamed], exit 3. Never the legacy digest: a signature over it is valid on no chain of today.
     */
    fun signingRule(): SigningContext = chainOf(nodeInfo(), givenApi)

    /** POST /api/v1/transactions; [judgePost] says what the answer means. Throws ToolError without an answer. */
    fun submit(payload: JsonObject): Reply = call("POST", "/api/v1/transactions", JsonText.dumps(payload).toByteArray())

    /** The node's answer to an accepted transaction. Give its hash (hex): an answer that does not name it is no acceptance. */
    @JvmOverloads fun submitOrThrow(payload: JsonObject, txHash: String = ""): JsonElement {
        val r = submit(payload)
        val (outcome, code, words) = judgePost(r.status, r.body(), txHash, givenApi, location)
        if (outcome != "accepted") throw ToolError(code, words, mapOf("http_code" to JsonPrimitive(r.status), "api_response" to r.body(), "outcome" to JsonPrimitive(outcome)))
        return r.body()
    }

    private fun refusal(r: Reply, notFound: String?): ToolError {
        val extra = mapOf("http_code" to JsonPrimitive(r.status), "api_response" to r.body())
        return if (notFound != null && r.status == 404) ToolError(ExitCode.NOT_FOUND, notFound, extra) else ToolError(ExitCode.classifyNodeError(r.status, r.text), r.text, extra)
    }

    /** GET /api/v1/transactions/<hash>/status; a 404 answers status not_found rather than throwing. */
    fun status(hash: String): JsonObject {
        val r = call("GET", "/api/v1/transactions/$hash/status")
        if (r.status != 200 && r.status != 404) throw refusal(r, null)
        val out = linkedMapOf<String, JsonElement>("transaction_hash" to JsonPrimitive(hash), "status" to JsonPrimitive(if (r.status == 404) "not_found" else "unknown"))
        (r.json as? JsonObject)?.let { out.putAll(it) }
        out["http_code"] = JsonPrimitive(r.status)
        return JsonObject(out)
    }

    /** GET /api/v1/transactions/<hash>; exit 7 when unknown. */
    fun transaction(hash: String): JsonElement {
        val r = call("GET", "/api/v1/transactions/$hash")
        if (r.status != 200) throw refusal(r, "Transaction not found")
        return r.body()
    }

    /** GET /api/v1/accounts/<address>; exit 7 when unknown. */
    fun account(address: String): JsonElement {
        val r = call("GET", "/api/v1/accounts/" + quote(address))
        if (r.status != 200) throw refusal(r, "Account not found")
        return r.body()
    }

    /** GET /api/v1/nodes: the node registry, each node with its node_public_key (the key hash on a chain with typed node keys) and owner account_address (hex). */
    fun nodes(): JsonElement {
        val r = call("GET", "/api/v1/nodes")
        if (r.status != 200) throw ToolError(ExitCode.INTERNAL, "Failed to fetch the registered node owner from $api", mapOf("http_code" to JsonPrimitive(r.status)))
        return r.json ?: throw ToolError(ExitCode.INTERNAL, "Cannot read the registered node owner: the reply is not JSON")
    }

    /**
     * GET /api/v1/blocks/latest: the reference block for a proof of ownership (`block_hash`, or a gateway's `hash`). Both are signed:
     * the hash a text of 64 hex, the height a whole number of 32 bits, or it is no answer (api.md 3).
     */
    fun latestBlock(): Custom.ReferenceBlock {
        val r = call("GET", "/api/v1/blocks/latest")
        val m = r.json as? JsonObject
        val named = m?.get("block_hash")   // not there, null or an empty text: a gateway's `hash`; any other kind is no answer
        val h = JsonText.text(if (named == null || named is JsonNull || JsonText.text(named) == "") m?.get("hash") else named); val height = JsonText.whole64(m?.get("height"))
        if (r.status != 200 || h == null || !Encoding.isHex(h, 64) || height == null || height !in 0..0xffffffffL) throw ToolError(ExitCode.INTERNAL, "Failed to fetch latest block from $api", mapOf("http_code" to JsonPrimitive(r.status)))
        return Custom.ReferenceBlock(Encoding.hexToBytes(h), height.toInt())
    }

    /** A node's URL as it was read. */
    internal class NodeUrl(val asked: String, val refused: String, val scheme: String = "", val host: String = "", val named: String = "", val port: Int = 0, val prefix: String = "")

    companion object {
        /** An answer of a node is read up to 4 MiB; a longer one is no answer of a node (api.md). */
        const val ANSWER_LIMIT = 4 * 1024 * 1024
        private val TWO64 = BigInteger.ONE.shiftLeft(64)

        /** What a host that is nothing but hex characters is refused with; %d = how many. */
        const val NO_MACHINE = "the node URL is refused: it is nothing but %d hex characters, which names no machine. They are not repeated: they may be a key " +
            "given in the wrong place. Nothing was asked of it"
        // A host that is nothing but hex characters, 48 or more, with or without 0x before them, names no machine: it is a value from
        // another place, and asking it would carry it to a name server (cli-contract.md 2).
        private val HEX_HOST = Regex("(?:0[xX])?[0-9a-fA-F]{48,}")

        private fun quote(text: String): String {
            val out = StringBuilder()
            for (b in text.toByteArray(Charsets.UTF_8)) {
                val c = (b.toInt() and 0xff).toChar()
                if (c in 'a'..'z' || c in 'A'..'Z' || c in '0'..'9' || c in "_.-~") out.append(c) else out.append("%%%02X".format(b.toInt() and 0xff))
            }
            return out.toString()
        }

        internal fun readUrl(url: String): NodeUrl {
            fun refused(why: String) = NodeUrl("", "the node URL $url $why")
            var scheme = "http"; var rest = url
            if (url.take(8).lowercase() == "https://") { scheme = "https"; rest = url.substring(8) }
            else if (url.take(7).lowercase() == "http://") rest = url.substring(7)
            else if ("://" in url) return refused("is neither http:// nor https://")
            val slash = rest.indexOf('/')
            val authority = if (slash < 0) rest else rest.substring(0, slash)
            val path = if (slash < 0) "" else rest.substring(slash)
            fun bad(c: Char) = c.code < 0x21 || c.code == 0x7f || c == '\\'
            if (authority.any { bad(it) || it in "@?#" }) return refused("is refused: its host part holds '@', '?', '#', a backslash, a space or a control character")
            if (path.any { bad(it) || it in "?#" }) return refused("is refused: its path holds '?', '#', a backslash, a space or a control character")
            var port: String? = null
            val host: String; val named: String
            if (authority.startsWith("[")) {
                val close = authority.indexOf(']')
                if (close < 0) return refused("opens an IPv6 address with '[' and does not close it")
                host = authority.substring(1, close)
                val after = authority.substring(close + 1)
                if (after.isNotEmpty()) { if (after[0] != ':') return refused("has something after its IPv6 address that is not a port"); port = after.substring(1) }
                if (!host.all { it in '0'..'9' || it in 'a'..'f' || it in 'A'..'F' || it == ':' || it == '.' }) return refused("has a malformed IPv6 address")
                named = "[${host.lowercase()}]"
            } else {
                val colon = authority.indexOf(':')
                host = if (colon < 0) authority else authority.substring(0, colon)
                if (colon >= 0) { port = authority.substring(colon + 1); if (':' in port) return refused("has more than one ':' (an IPv6 address goes in brackets)") }
                named = host.lowercase()
            }
            if (host.isEmpty()) return refused("names no host")
            if (HEX_HOST.matches(host)) return NodeUrl("", NO_MACHINE.format(host.length))
            var number = if (scheme == "https") 443 else 80
            if (port != null) {
                if (port.length !in 1..5 || !port.all { it in '0'..'9' } || port.toInt() !in 1..65535) return refused("has a port that is not a number from 1 to 65535")
                number = port.toInt()
            }
            val prefix = path.trimEnd('/')
            val shown = named + if (port != null) ":$number" else ""
            return NodeUrl("$scheme://$shown$prefix", "", scheme, host.lowercase(), shown, number, prefix)
        }

        /**
         * A node's URL as every tool reads it (cli-contract.md 2): Pair(the URL that is asked, "") or Pair("", why it is refused,
         * in the C++ tools' words). http or https, and http when the text has no scheme; a host; a port from 1 to 65535 in digits,
         * else the scheme's; a path, kept as the API's prefix. Refused: another scheme, no host, '@', '?', '#', a backslash, a space
         * or a control character, a port that is no number, an IPv6 address without its closing bracket, and a host that is nothing
         * but 48 or more hex characters (a key in the place of the address: it is never looked up, and the refusal does not repeat it).
         */
        @JvmStatic fun nodeUrl(url: String): Pair<String, String> = readUrl(url).let { it.asked to it.refused }

        /** The URL is refused because its host is nothing but hex characters: so also when nothing would be asked of it (--offline). */
        @JvmStatic fun urlMayBeAKey(url: String): Boolean = readUrl(url).refused.startsWith(NO_MACHINE.substringBefore("%d"))

        /** The chain a node/info answer names, or [NoChainNamed]. [api]: the address, for the words. */
        @JvmStatic fun chainOf(info: JsonElement, api: String): SigningContext {
            val o = info as? JsonObject
            val version = JsonText.whole(o?.get("signing_version")); val g = JsonText.text(o?.get("genesis_hash"))
            if (version == null || version < BigInteger.TWO || version >= TWO64 || g == null || !Encoding.isHex(g, 64))
                throw NoChainNamed(ExitCode.NODE_UNREACHABLE, "the API at $api does not name a chain to sign for (no signing_version 2 and genesis hash in " +
                    "/api/v1/node/info); pass --genesis <hex> to sign for a known chain")
            return SigningContext(2, Encoding.hexToBytes(g), NodeKeys.typedNodeKeys(o!!))
        }

        /** The upper-case code of a gateway's own refusal, made before it forwards anything; "" for anything else. */
        private fun gatewayCode(answer: JsonElement): String {
            val o = answer as? JsonObject ?: return ""
            if ("success" in o || "code" in o) return ""
            val code = JsonText.text(o["error"]) ?: return ""
            return if (Regex("[A-Z][A-Z0-9_]{0,63}").matches(code)) code else ""
        }

        /**
         * What the answer to a submission says (api.md 2a): Triple(outcome, exit code, words). [answer] is the parsed JSON, or
         * the text; [api] the address the submission went to and [location] the header of a redirect, for the words.
         */
        @JvmStatic @JvmOverloads
        fun judgePost(status: Int, answer: JsonElement, txHash: String = "", api: String = "", location: String = ""): Triple<String, Int, String> {
            val o = answer as? JsonObject
            val said = JsonText.text(o?.get("error")) ?: ""
            val code = gatewayCode(answer)
            if (status in 200..299) {
                if (txHash.isEmpty() || (o != null && (o["transaction_hash"]?.let { JsonText.words(it) } ?: "").lowercase() == txHash)) return Triple("accepted", 0, "")
                return Triple("unknown", ExitCode.REJECTED, "the API answered HTTP $status without naming this transaction (no matching transaction_hash): it may not be a ZooBC node")
            }
            val text = said.ifEmpty { JsonText.text(answer) ?: JsonText.dumps(answer) }
            if (status in 300..399)
                return Triple("not_sent", ExitCode.NODE_UNREACHABLE, "the API at $api answered a redirect (HTTP $status to ${location.ifEmpty { "no Location" }}) and took nothing; give the address it names as --api")
            if (status >= 500) return Triple(if (status == 503 && said.isNotEmpty() && code.isEmpty()) "not_sent" else "unknown", ExitCode.NODE_BUSY, text)
            if (status == 429) return Triple("not_sent", ExitCode.NODE_BUSY, text)
            if (code.isNotEmpty())
                return Triple("not_sent", ExitCode.NODE_UNREACHABLE, "the gateway did not forward it (HTTP $status $code: ${o?.get("message")?.let { JsonText.words(it) } ?: ""}): no node received it from this request")
            if (said.isNotEmpty()) return Triple("refused", ExitCode.classifyNodeError(status, said), said)
            return Triple("unknown", ExitCode.NODE_UNREACHABLE, "the API answered HTTP $status in no node's words (${text.take(200)}): whether a node received it is unknown")
        }
    }
}
