// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc

import java.math.BigInteger

/** Parameter validation and the generic body serialiser driven by spec/transactions (encodings of index.json). */
object Body {
    private val TWO64 = BigInteger.ONE.shiftLeft(64)
    private val LIMITS = mapOf(
        "int64" to (BigInteger.valueOf(Long.MIN_VALUE) to BigInteger.valueOf(Long.MAX_VALUE)), "uint64" to (BigInteger.ZERO to TWO64 - BigInteger.ONE),
        "uint32" to (BigInteger.ZERO to BigInteger.valueOf(0xffffffffL)), "uint8" to (BigInteger.ZERO to BigInteger.valueOf(255)))
    @JvmField val INTEGER_KINDS = LIMITS.keys

    /** A refused value as an error text repeats it: never one that may be a private key given in the wrong place. */
    @JvmStatic fun shown(value: String): String = if (Typed.mayBeAKey(value)) "a text that may be a private key (not repeated here)" else "\"$value\""

    /**
     * A whole number as it is written (cli-contract.md 7): the digits 0 to 9 and nothing else, [minus]: with a minus in front or
     * without. No plus sign, no space or line end before or after, no digit of another script.
     */
    @JvmStatic @JvmOverloads fun digitsOnly(text: String, minus: Boolean = false): Boolean {
        val t = if (minus && text.startsWith("-")) text.substring(1) else text
        return t.isNotEmpty() && t.all { it in '0'..'9' }
    }

    /** The value of a whole number of [kind]; a usage error for anything else. */
    @JvmStatic fun parseBig(value: String, kind: String, name: String): BigInteger {
        if (!digitsOnly(value, true)) throw ToolError.usage("$name must be a whole number, got ${shown(value)}")
        val v = BigInteger(value)
        // the minus, not the value: -0 too; before the range, which would say less
        if (value.startsWith("-") && kind in listOf("uint64", "uint32", "uint8")) throw ToolError.usage("$name must not be negative, got: $value")
        val (lo, hi) = LIMITS[kind] ?: LIMITS["int64"]!!
        if (v < lo || v > hi) throw ToolError.usage("$name is out of range for $kind")
        return v
    }

    /** [parseBig] as 64 bits: a uint64 above 2^63 - 1 is the same eight bytes. */
    @JvmStatic fun parseInteger(value: String, kind: String, name: String): Long = parseBig(value, kind, name).toLong()

    // Split policy (type 54): shares are basis points, 1 = 0.01%. Integer arithmetic only — never a
    // float — so 29.5 is exactly 2950 here, in every other port, and in the C++ reference.
    const val SPLIT_POLICY_MAX_RECIPIENTS = 10
    const val SPLIT_POLICY_SCALE = 10000

    @JvmStatic @JvmOverloads fun percentToBasisPoints(pct: String, src: String = "share"): Int {
        val dot = pct.indexOf('.')
        val intPart = if (dot < 0) pct else pct.substring(0, dot)
        var frac = if (dot < 0) "" else pct.substring(dot + 1)
        if (frac.length > 2) throw ToolError.usage("$src: share ${shown(pct)} takes at most two decimals")
        while (frac.length < 2) frac += "0"
        val digits = intPart.ifEmpty { "0" } + frac
        if (!digitsOnly(digits)) throw ToolError.usage("$src: share ${shown(pct)} is not a number")
        val n = BigInteger(digits)
        if (n < BigInteger.ONE || n > BigInteger.valueOf(SPLIT_POLICY_SCALE.toLong())) throw ToolError.usage("$src: share ${shown(pct)} must be between 0.01 and 100")
        return n.toInt()
    }

    private fun strip(s: String) = s.trim { it == ' ' || it == '\t' }

    /** A comma list, split off spaces and tabs only: a line end is no space of a list, the entry is refused with it. */
    @JvmStatic fun splitList(s: String): List<String> = s.split(",").map { strip(it) }.filter { it.isNotEmpty() }

    /** An account parameter read for a check; a usage error in the words of addresses.md 3. */
    private fun account(value: String, name: String, role: String = ""): ParsedAddress =
        try { Address.parseAccount(value, "", role) } catch (e: NodeAccountError) { throw ToolError.usage(e.message ?: "") }
        catch (e: IllegalArgumentException) { throw ToolError.usage("invalid $name: ${e.message}") }

    /** Check one value against its parameter kind; returns the value to keep. */
    @JvmStatic fun validateParam(p: ParamDef, value: String): String {
        val name = p.name
        val size = value.toByteArray().size
        if (size < (p.min_bytes ?: 0)) throw ToolError.usage(if (size == 0) "$name must not be empty" else "$name must be at least ${p.min_bytes} bytes long")
        if (p.max_bytes != null && size > p.max_bytes) throw ToolError.usage("$name must be at most ${p.max_bytes} bytes long, got $size")
        when (p.kind) {
            "privkey" -> {
                val keys = if (p.list) splitList(value) else listOf(value)
                if (keys.isEmpty() || !keys.all { Encoding.isHex(it, 64) })
                    throw ToolError.usage(if (p.list) "$name must be private keys of 64 hex characters, comma separated" else "$name must be 64 hex characters (a 32-byte private key)")
            }
            "address" -> if (account(value, name, name).type != AccountType.ZOOBC && p.zbc_only) throw ToolError.usage("invalid $name: a ZooBC account (ZBC_...) is needed here")
            "address_list" -> for (a in splitList(value)) try { Address.parseAccount(a) } catch (e: IllegalArgumentException) { throw ToolError.usage("invalid $name entry $a: ${e.message}") }
            // the shares are read when the body is built; a node's name is refused here
            "split_list" -> splitList(value).firstOrNull { Address.isNodeName(it) }?.let { throw ToolError.usage("invalid $name entry $it: ${Address.NODE_NAME}") }
            "key" -> try { Address.parseKey32(value) } catch (e: IllegalArgumentException) { throw ToolError.usage("invalid $name: ${e.message}") }
            in INTEGER_KINDS -> {
                val n = parseBig(value, p.kind, name)
                // No number is negative (cli-contract.md 7): the minus is refused, so -0 too. An id may have one: 8 bytes of a hash
                // read with a sign, kind int64 and no `min`.
                if (value.startsWith("-") && (p.kind != "int64" || (p.min ?: -1) >= 0)) throw ToolError.usage("$name must not be negative, got: $value")
                if ((p.min != null && n < BigInteger.valueOf(p.min)) || (p.max != null && n > BigInteger.valueOf(p.max)))
                    throw ToolError.usage(if (p.max == null) "$name must be at least ${p.min}" else "$name must be between ${p.min ?: 0} and ${p.max}")
                if (p.not_zero && n.signum() == 0) throw ToolError.usage("$name must not be 0")
                return value
            }
            "hex32" -> if (!Encoding.isHex(value, 64)) throw ToolError.usage("$name must be 64 hex characters (32 bytes)")
            "hexbytes" -> if (!Encoding.isHex(value)) throw ToolError.usage("$name must be hex")
        }
        return value
    }

    /** What the generic serialiser cannot read from the parameters. */
    class Context @JvmOverloads constructor(val sender: KeyPair? = null, val files: Map<String, ByteArray> = emptyMap(), val computed: MutableMap<String, ByteArray> = mutableMapOf())

    private fun number(v: String): BigInteger = if (digitsOnly(v, true)) BigInteger(v) else throw ToolError.usage("a whole number is expected, got ${shown(v)}")

    private fun holds(whenExpr: String, params: Map<String, String>): Boolean {
        val m = Regex("(\\w+) != (0|'')").matchEntire(whenExpr) ?: throw ToolError.internal("unsupported condition $whenExpr")
        val v = params[m.groupValues[1]] ?: ""
        return if (m.groupValues[2] == "0") number(v.ifEmpty { "0" }).signum() != 0 else v.isNotEmpty()
    }

    /** Serialise one body field. */
    @JvmStatic fun encodeField(f: FieldDef, params: Map<String, String>, ctx: Context): ByteArray {
        ctx.computed[f.name]?.let { return it }
        val src = f.from
        var value = params[src] ?: ""
        if (f.when_zero != null && (value.isEmpty() || number(value).signum() <= 0)) value = params[f.when_zero] ?: "0"
        return when (f.encoding) {
            "u8" -> byteArrayOf(parseInteger(value, "uint8", f.name).toByte())
            "u16le" -> { val n = parseInteger(value, "uint32", f.name); if (n > 65535) throw ToolError.usage("${f.name} must be between 0 and 65535"); Bytes.le16(n.toInt()) }
            "u32le" -> Bytes.le32(parseInteger(value, "uint32", f.name).toInt())
            "u64le" -> Bytes.le64(parseInteger(value, "int64", f.name))
            "hex" -> { val b = hexOrUsage(value, src); if (f.size != null && b.size != f.size) throw ToolError.usage("$src must be ${f.size} bytes (${2 * f.size} hex)"); b }
            "hex16", "str16" -> {
                val b = if (f.encoding == "hex16") hexOrUsage(value, src) else value.toByteArray()
                if (b.size > 65535) throw ToolError.usage("$src is longer than 65535 bytes")   // refused, never cut
                Bytes.le16(b.size) + b
            }
            "bytes32" -> { val b = ctx.files[src] ?: hexOrUsage(value, src); Bytes.le32(b.size) + b }
            "str8" -> { val b = value.toByteArray(); if (b.size > 255) throw ToolError.usage("$src is longer than 255 bytes"); byteArrayOf(b.size.toByte()) + b }
            "str32" -> { val b = value.toByteArray(); Bytes.le32(b.size) + b }
            "address" -> account(value, src, src).bytes
            "address32" -> { val a = account(value, src, src).bytes; Bytes.le32(a.size) + a }
            "address8" -> { val a = account(value, src, src).bytes; byteArrayOf(a.size.toByte()) + a }
            "address_list" -> splitList(value).fold(ByteArray(0)) { acc, a -> acc + account(a, src).bytes }
            "address_list8" -> { val items = splitList(value); if (items.size > 255) throw ToolError.usage("$src: at most 255 entries"); items.fold(byteArrayOf(items.size.toByte())) { acc, a -> acc + account(a, src).bytes } }
            "split_list8" -> {
                var items = splitList(value)
                if (items.size == 1 && (items[0] == "clear" || items[0] == "none")) items = emptyList()
                if (items.size > SPLIT_POLICY_MAX_RECIPIENTS) throw ToolError.usage("$src: at most $SPLIT_POLICY_MAX_RECIPIENTS recipients")
                var out = byteArrayOf(items.size.toByte())
                var total = 0
                for (it in items) {
                    val eq = it.indexOf('=')
                    if (eq < 0) throw ToolError.usage("$src: ${shown(it)} is not ADDRESS=PERCENT")
                    val bp = percentToBasisPoints(strip(it.substring(eq + 1)), src)
                    total += bp
                    val a = account(strip(it.substring(0, eq)), src).bytes
                    out += byteArrayOf(a.size.toByte()) + a + Bytes.le16(bp)
                }
                if (total > SPLIT_POLICY_SCALE) throw ToolError.usage("$src: shares add up to more than 100%")
                out
            }
            "sender_address" -> (ctx.sender ?: throw ToolError.internal("no sender")).accountBytes
            "pubkey_of_key" -> if (Encoding.isHex(value, 64)) KeyPair.fromHex(value).publicKey else throw ToolError.usage("$src must be 64 hex characters (a 32-byte private key)")
            "key32" -> try { Address.parseKey32(value) } catch (e: IllegalArgumentException) { throw ToolError.usage("invalid $src: ${e.message}") }
            "literal" -> Encoding.hexToBytes(f.value ?: "")
            "custom" -> throw ToolError.internal("field ${f.name} needs a custom hook")
            else -> throw ToolError.internal("unknown encoding ${f.encoding}")
        }
    }

    private fun hexOrUsage(v: String, name: String) = if (Encoding.isHex(v)) Encoding.hexToBytes(v) else throw ToolError.usage("$name must be hex")

    /** The whole body of a non-custom transaction; the context's `computed` carries what custom hooks produced. */
    @JvmStatic fun build(def: TxDef, params: Map<String, String>, ctx: Context): ByteArray {
        var out = ByteArray(0)
        for (f in def.body) {
            if (f.`when` != null && !holds(f.`when`, params)) continue
            out += encodeField(f, params, ctx)
        }
        return out
    }
}
