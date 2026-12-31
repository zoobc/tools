// SPDX-License-Identifier: MIT
// Copyright (c) 2024-2026 ZooBC Foundation and Roberto Capodieci
package foundation.zoobc.zbc

import kotlinx.serialization.json.JsonElement
import kotlinx.serialization.json.JsonObject
import kotlinx.serialization.json.JsonPrimitive

/** Exit codes and error classes of spec/cli-contract.md section 5. */
object ExitCode {
    const val OK = 0; const val INTERNAL = 1; const val USAGE = 2; const val NODE_UNREACHABLE = 3; const val INSUFFICIENT_BALANCE = 4
    const val FEE_TOO_LOW = 5; const val REJECTED = 6; const val NOT_FOUND = 7; const val TIMEOUT = 8; const val NODE_BUSY = 9; const val VERIFY_FAILED = 10

    fun errorClass(code: Int): String = when (code) {
        0 -> "ok"; 2 -> "usage"; 3 -> "node_unreachable"; 4 -> "insufficient_balance"; 5 -> "fee_too_low"; 6 -> "rejected"
        7 -> "not_found"; 8 -> "timeout"; 9 -> "node_busy"; 10 -> "verify_failed"; else -> "internal"
    }

    /** Classify a node's rejection into an exit code (spec/api.md section 2). */
    fun classifyNodeError(httpCode: Int, text: String): Int {
        if (httpCode == 0) return NODE_UNREACHABLE
        if (httpCode >= 500) return NODE_BUSY
        val t = text.lowercase()
        return when {
            "fee too low" in t -> FEE_TOO_LOW
            "insufficient balance" in t || "insufficient spendable" in t || "account does not exist" in t -> INSUFFICIENT_BALANCE
            "not found" in t || "unknown token" in t || "unknown or expired token" in t || "unknown app" in t -> NOT_FOUND
            else -> REJECTED
        }
    }
}

/** An error that carries its exit code; [extra] is merged into the JSON error object. */
open class ToolError(val code: Int, message: String, val extra: Map<String, JsonElement> = emptyMap()) : Exception(message) {
    /** The words, never null. */
    val text: String get() = message ?: ""

    fun toJson(): JsonObject = JsonObject(
        linkedMapOf<String, JsonElement>("success" to JsonPrimitive(false), "error" to JsonPrimitive(text), "exit_code" to JsonPrimitive(code),
            "error_class" to JsonPrimitive(ExitCode.errorClass(code))) + extra
    )
    companion object {
        @JvmStatic fun usage(message: String) = ToolError(ExitCode.USAGE, message)
        @JvmStatic fun internal(message: String) = ToolError(ExitCode.INTERNAL, message)
    }
}

/** A node's name, or its account, where another account is asked. The text is shown as it is, without anything before it. */
class NodeAccountError(message: String) : IllegalArgumentException(message)

/**
 * What was typed for this run (the command line, the text of --json-input, a line of a batch file, the values of the
 * environment the tool reads) and may be a key (cli-contract.md 4): 48 or more hex characters in a row, wherever they stand;
 * or a whole value of 60 to 130 bytes that is hex but for one or two of them, a key with a slip or with its 0x. No error and
 * no progress line repeats such a value: it may be a key given one place too far, and whoever runs a tool as a child process
 * logs its error. A hash the tool or a node names stays as it is.
 */
object Typed {
    const val HEX_RUN = 48
    private val RUN = Regex("[0-9a-fA-F]{$HEX_RUN,}")
    private const val MARKS = "\"'=:,;/@?&()[]{}<>|"   // what an option or a JSON text puts around a value
    private val typed = ArrayList<String>()   // runs of hex characters, lower case
    private val whole = ArrayList<String>()   // whole values that are hex but for one or two characters, lower case

    private fun isHexChar(c: Int) = c in '0'.code..'9'.code || c in 'a'.code..'f'.code || c in 'A'.code..'F'.code

    /** A whole value of 60 to 130 bytes of which one or two are no hex character. */
    @JvmStatic fun hexButForTwo(value: String): Boolean {
        val bytes = value.toByteArray(Charsets.UTF_8).size
        if (bytes < 60 || bytes > 130) return false
        val points = value.codePointCount(0, value.length)
        val odd = value.codePoints().filter { !isHexChar(it) }.count().toInt() + (bytes - points)
        return odd in 1..2
    }

    /** The length of the longest run of [HEX_RUN] or more hex characters in [text]; 0 when it holds none. */
    @JvmStatic fun longestHexRun(text: String): Int = RUN.findAll(text).maxOfOrNull { it.value.length } ?: 0

    /** One of the two limits holds for this value. */
    @JvmStatic fun mayBeAKey(value: String): Boolean = RUN.containsMatchIn(value) || hexButForTwo(value)

    private fun noteWhole(part: String) { if (hexButForTwo(part)) synchronized(this) { whole.add(part.lowercase()) } }

    private fun split(text: String, marks: String): List<String> {
        val parts = ArrayList<String>(); val cur = StringBuilder()
        for (c in text) if (c in marks) { parts.add(cur.toString()); cur.setLength(0) } else cur.append(c)
        parts.add(cur.toString())
        return parts
    }

    @JvmStatic fun note(vararg texts: String) {
        for (text in texts) {
            synchronized(this) { RUN.findAll(text).forEach { typed.add(it.value.lowercase()) } }
            // the value as a whole, without the dashes of an option's name, and each part of it between the marks: once with white
            // space as a mark too, once without (a key pasted as a wrapped line is one part)
            noteWhole(text)
            if (text.startsWith("-") && text.trimStart('-').isNotEmpty()) noteWhole(text.trimStart('-'))
            for (marks in listOf("$MARKS \t\r\n", MARKS)) {
                val parts = split(text, marks)
                if (parts.size > 1) parts.forEach { noteWhole(it) }
            }
        }
    }

    @JvmStatic fun forget() = synchronized(this) { typed.clear(); whole.clear() }

    /**
     * [text] with every typed value that may be a key named, not shown: a whole value that is hex but for one or two
     * characters, and every run of 48 or more hex characters that was typed (or holds, or is held by, one that was).
     */
    @JvmStatic fun without(text: String): String = synchronized(this) {
        if (typed.isEmpty() && whole.isEmpty()) return text
        var t = text
        for (w in whole) {
            val words = "<${w.codePointCount(0, w.length)} characters, not repeated: they may be a key>"
            t = Regex(Regex.escape(w), RegexOption.IGNORE_CASE).replace(t) { words }
        }
        RUN.replace(t) { m ->
            val run = m.value.lowercase()
            if (typed.any { run in it || it in run }) "<${run.length} hex characters, not repeated: they may be a key>" else m.value
        }
    }
}
