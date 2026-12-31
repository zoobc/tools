// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc

import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonArray
import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonNull
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive
import java.math.BigDecimal
import java.math.BigInteger
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/**
 * JSON as a node writes it (RFC 8259), and nothing else: no NaN, no Infinity, no bare word, no number with a leading zero,
 * no byte that is no UTF-8, no half of a surrogate pair (api.md 1). A text that is not that is no JSON, all of it. A number keeps the text it was written
 * with, so 2, 2.0 and 18446744073709551616 are told apart.
 */
object JsonText {
    private const val MAX_DEPTH = 200

    /** The value of a JSON text, or null when the text is no JSON. */
    @JvmStatic fun parse(text: String): JsonElement? {
        if (!Checker(text).whole()) return null
        return try { Json.parseToJsonElement(text) } catch (e: Exception) { null }
    }

    /** The value of the bytes of a JSON text; null when they are no UTF-8 or no JSON. */
    @JvmStatic fun parse(bytes: ByteArray): JsonElement? = utf8(bytes)?.let { parse(it) }

    /** The text of UTF-8 bytes; null when they are none. Never a text with U+FFFD in the place of what could not be read. */
    @JvmStatic fun utf8(bytes: ByteArray): String? =
        try { Charsets.UTF_8.newDecoder().onMalformedInput(CodingErrorAction.REPORT).onUnmappableCharacter(CodingErrorAction.REPORT).decode(ByteBuffer.wrap(bytes)).toString() }
        catch (e: CharacterCodingException) { null }

    private class Checker(val s: String) {
        var i = 0
        fun whole(): Boolean { ws(); if (!value(0)) return false; ws(); return i == s.length }
        fun ws() { while (i < s.length && (s[i] == ' ' || s[i] == '\t' || s[i] == '\n' || s[i] == '\r')) i++ }
        fun word(w: String): Boolean { if (s.startsWith(w, i)) { i += w.length; return true }; return false }
        fun value(depth: Int): Boolean {
            if (i >= s.length || depth > MAX_DEPTH) return false
            return when (s[i]) {
                '{' -> members(depth, '}', true)
                '[' -> members(depth, ']', false)
                '"' -> string()
                't' -> word("true"); 'f' -> word("false"); 'n' -> word("null")
                else -> number()
            }
        }
        fun members(depth: Int, close: Char, named: Boolean): Boolean {
            i++; ws()
            if (i < s.length && s[i] == close) { i++; return true }
            while (true) {
                ws()
                if (named) { if (!string()) return false; ws(); if (i >= s.length || s[i] != ':') return false; i++; ws() }
                if (!value(depth + 1)) return false
                ws(); if (i >= s.length) return false
                if (s[i] == ',') { i++; continue }
                if (s[i] == close) { i++; return true }
                return false
            }
        }
        fun string(): Boolean {
            if (i >= s.length || s[i] != '"') return false
            i++
            var half = false   // the first half of a surrogate pair was read: the second has to follow at once
            while (i < s.length) {
                val c = s[i]
                val unit = if (c == '\\' && i + 6 <= s.length && s[i + 1] == 'u') (s.substring(i + 2, i + 6).toIntOrNull(16) ?: 0).toChar() else c
                if (unit.isLowSurrogate() != half) return false
                half = unit.isHighSurrogate()
                if (c == '"') { i++; return true }
                if (c < ' ') return false
                if (c == '\\') {
                    if (i + 1 >= s.length) return false
                    val e = s[i + 1]
                    if (e == 'u') {
                        if (i + 6 > s.length || !(2..5).all { s[i + it].let { h -> h in '0'..'9' || h in 'a'..'f' || h in 'A'..'F' } }) return false
                        i += 6; continue
                    }
                    if (e !in "\"\\/bfnrt") return false
                    i += 2; continue
                }
                i++
            }
            return false
        }
        fun digits(): Boolean { val from = i; while (i < s.length && s[i] in '0'..'9') i++; return i > from }
        fun number(): Boolean {
            if (i < s.length && s[i] == '-') i++
            if (i >= s.length) return false
            if (s[i] == '0') i++ else if (!digits()) return false
            if (i < s.length && s[i] == '.') { i++; if (!digits()) return false }
            if (i < s.length && (s[i] == 'e' || s[i] == 'E')) { i++; if (i < s.length && (s[i] == '+' || s[i] == '-')) i++; if (!digits()) return false }
            return true
        }
    }

    private fun quote(text: String, ascii: Boolean, out: StringBuilder) {
        out.append('"')
        for (c in text) when {
            c == '"' -> out.append("\\\""); c == '\\' -> out.append("\\\\"); c == '\n' -> out.append("\\n"); c == '\r' -> out.append("\\r"); c == '\t' -> out.append("\\t")
            c == '\b' -> out.append("\\b"); c == '\u000c' -> out.append("\\f")
            c < ' ' || (ascii && c.code > 0x7e) -> out.append("\\u%04x".format(c.code))
            else -> out.append(c)
        }
        out.append('"')
    }

    private fun write(e: JsonElement, out: StringBuilder, indent: Int, ascii: Boolean, pretty: Boolean) {
        fun line(n: Int) { if (pretty) { out.append('\n'); repeat(n) { out.append("  ") } } }
        when (e) {
            is JsonNull -> out.append("null")
            is JsonPrimitive -> if (e.isString) quote(e.content, ascii, out) else out.append(e.content)
            is JsonArray -> {
                if (e.isEmpty()) { out.append("[]"); return }
                out.append('[')
                e.forEachIndexed { k, x -> if (k > 0) out.append(if (pretty) "," else ", "); line(indent + 1); write(x, out, indent + 1, ascii, pretty) }
                line(indent); out.append(']')
            }
            is JsonObject -> {
                if (e.isEmpty()) { out.append("{}"); return }
                out.append('{')
                var k = 0
                for ((name, x) in e) { if (k++ > 0) out.append(if (pretty) "," else ", "); line(indent + 1); quote(name, ascii, out); out.append(": "); write(x, out, indent + 1, ascii, pretty) }
                line(indent); out.append('}')
            }
        }
    }

    /** One line, `, ` and `: ` between the parts, everything outside ASCII escaped. */
    @JvmStatic fun dumps(e: JsonElement): String = StringBuilder().also { write(e, it, 0, true, false) }.toString()

    /** Indented by two spaces, as the tools print an answer. */
    @JvmStatic fun pretty(e: JsonElement): String = StringBuilder().also { write(e, it, 0, false, true) }.toString()

    // ---- what a value of a node's answer is -----------------------------------------------------------

    private val WHOLE = Regex("-?[0-9]+")

    /** A JSON integer: a number written without a fraction and without an exponent. Never true, never a text. */
    @JvmStatic fun whole(e: JsonElement?): BigInteger? =
        if (e is JsonPrimitive && e !is JsonNull && !e.isString && WHOLE.matches(e.content)) BigInteger(e.content) else null

    @JvmStatic fun text(e: JsonElement?): String? = if (e is JsonPrimitive && e !is JsonNull && e.isString) e.content else null
    @JvmStatic fun isTrue(e: JsonElement?): Boolean = e is JsonPrimitive && e !is JsonNull && !e.isString && e.content == "true"
    @JvmStatic fun isBool(e: JsonElement?): Boolean = e is JsonPrimitive && e !is JsonNull && !e.isString && (e.content == "true" || e.content == "false")
    @JvmStatic fun list(e: JsonElement?): JsonArray? = e as? JsonArray
    @JvmStatic fun obj(e: JsonElement?): JsonObject? = e as? JsonObject

    /** Whether a value counts as given: not null, not false, not 0, not empty. */
    @JvmStatic fun given(e: JsonElement?): Boolean = when (e) {
        null, is JsonNull -> false
        is JsonArray -> e.isNotEmpty()
        is JsonObject -> e.isNotEmpty()
        is JsonPrimitive -> if (e.isString) e.content.isNotEmpty() else when (e.content) {
            "true" -> true; "false" -> false
            else -> try { BigDecimal(e.content).signum() != 0 } catch (x: NumberFormatException) { true }
        }
    }

    /** A value as words: a text as it is, a number as it is written. */
    @JvmStatic fun words(e: JsonElement?): String = when (e) {
        null, is JsonNull -> "None"
        is JsonPrimitive -> if (e.isString) e.content else when (e.content) { "true" -> "True"; "false" -> "False"; else -> e.content }
        else -> dumps(e)
    }

    /** A JSON integer of 64 bits, -2^63 to 2^63 - 1: the only number an answer of a node holds. Never cut to fit: null for any other. */
    @JvmStatic fun whole64(e: JsonElement?): Long? = whole(e)?.takeIf { it.bitLength() <= 63 }?.toLong()

    /** A JSON number of a whole value. */
    @JvmStatic fun of(n: BigInteger): JsonPrimitive = JsonPrimitive(n as Number)
}
